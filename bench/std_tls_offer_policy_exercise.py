"""Loopback TLS version and named-group interoperability tests.

    IYI_PATH=src iyi build --release bench/std_tls_offer_policy_exercise.iyi -o /tmp/tls-offer
    python3 bench/std_tls_offer_policy_exercise.py /tmp/tls-offer -v
"""
import http.server
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives import serialization
from std_tls_server import Pki, issue, serve_one

BIN = Path(sys.argv.pop(1)).resolve()


class OfferPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.work = Path(cls.temp.name)
        cls.pki = Pki()
        pki = cls.pki
        cls.root = cls.work / "roots.pem"
        cls.root.write_bytes(pki.root.public_bytes(serialization.Encoding.PEM))
        key = cls.work / "key.pem"
        key.write_bytes(pki.keys["rsa"].private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cls.key = key
        leaf = issue("leaf", pki.keys["rsa"], pki.inter.subject, pki.inter_key,
                     False, ["*.tls.test", "localhost"])
        cls.chain = cls.work / "chain.pem"
        cls.chain.write_bytes(leaf.public_bytes(serialization.Encoding.PEM) +
                              pki.inter.public_bytes(serialization.Encoding.PEM))

    def call(self, port, minimum, maximum, groups, mode="tls", expected=0, contains=None, host="ok.tls.test"):
        result = subprocess.run([str(BIN), mode, str(self.root), str(port), minimum, maximum, groups, host],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        if contains:
            self.assertIn(contains, result.stdout)

    def serve(self, minimum, maximum, curve=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version, ctx.maximum_version = minimum, maximum
        ctx.load_cert_chain(self.chain, self.key)
        if curve:
            ctx.set_ecdh_curve(curve)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(.1)
        port = listener.getsockname()[1]
        stop = threading.Event()

        def run():
            with listener:
                while not stop.is_set():
                    try:
                        conn, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with conn:
                        conn.settimeout(4)
                        try:
                            with ctx.wrap_socket(conn, server_side=True):
                                pass
                        except (OSError, ssl.SSLError):
                            pass

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        self.addCleanup(lambda: (stop.set(), worker.join(5)))
        return port

    def test_exact_version_ranges(self):
        v12, v13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
        dual = self.serve(v12, v13)
        self.call(dual, "12", "12", "default", contains="verified TLSv1.2")
        self.call(dual, "13", "13", "default", contains="verified TLSv1.3")
        self.call(dual, "12", "13", "default", contains="verified TLSv1.3")
        only12 = self.serve(v12, v12)
        self.call(only12, "13", "13", "default", expected=2)
        only13 = self.serve(v13, v13)
        self.call(only13, "12", "12", "default", expected=2)

    def test_explicit_classical_groups_and_hrr(self):
        for version, label in ((ssl.TLSVersion.TLSv1_2, "12"), (ssl.TLSVersion.TLSv1_3, "13")):
            for openssl, iyi in (("X25519", "X25519"), ("prime256v1", "secp256r1"), ("secp384r1", "secp384r1")):
                with self.subTest(version=label, group=iyi):
                    port = self.serve(version, version, openssl)
                    self.call(port, label, label, iyi, contains=f"verified TLSv1.{2 if label == '12' else 3} {iyi}")
                    other = "secp256r1" if iyi != "secp256r1" else "X25519"
                    self.call(port, label, label, other, expected=2)
                    if label == "13":
                        self.call(port, label, label, other + "," + iyi, contains=f"verified TLSv1.3 {iyi}")

    def test_reject_unoffered_retry_and_selection(self):
        for host, message in (("hrr-unoffered-p256", "not offered"), ("sh-wrong-group", "not offered")):
            with self.subTest(host=host), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.settimeout(4)
                def run():
                    conn, _ = listener.accept()
                    serve_one(conn, self.pki)
                worker = threading.Thread(target=run, daemon=True)
                worker.start()
                self.call(listener.getsockname()[1], "13", "13", "X25519",
                          expected=2, contains=message, host=host + ".tls.test")
                worker.join(5)

    def test_invalid_offers_do_not_connect(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(.2)
            port = listener.getsockname()[1]
            for minimum, maximum, groups in (
                ("13", "12", "default"), ("13", "13", "empty"),
                ("13", "13", "X448"), ("13", "13", "X25519,X25519"),
                ("12", "12", "X25519MLKEM768"), ("12", "13", "X25519MLKEM768")):
                self.call(port, minimum, maximum, groups, mode="invalid", expected=2)
                self.call(port, minimum, maximum, groups, mode="invalid-http", expected=2)
            with self.assertRaises(TimeoutError):
                listener.accept()

    def test_http_keepalive_respects_changed_policy(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = tls.maximum_version = ssl.TLSVersion.TLSv1_3
        tls.set_ecdh_curve("X25519")
        tls.load_cert_chain(self.chain, self.key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), worker.join(3)))
        self.call(server.server_port, "13", "13", "X25519", mode="http", contains="HTTPS offer policy honored")


if __name__ == "__main__":
    unittest.main()
