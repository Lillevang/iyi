"""Exact leaf anchor checks using a compiled iyi exercise and synthetic PKI.

    IYI_PATH=src iyi build bench/std_tls_leaf_anchor_exercise.iyi -o /tmp/leaf-anchors
    python3 bench/std_tls_leaf_anchor_exercise.py /tmp/leaf-anchors
"""
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from std_tls_server import Pki, issue, NOW, DAY, serve_one

BIN = pathlib.Path(sys.argv.pop(1)).resolve()


class LeafAnchors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.work = pathlib.Path(cls.temp.name)
        cls.pki = Pki()
        pki = cls.pki
        cls.certs = {
            "leaf": pki.leaves["p256"],
            "root": pki.root,
            "wrong-name": pki.wrong_host,
            "expired": pki.expired,
            "untrusted": pki.untrusted,
            "no-sign": pki.no_sign,
            "same-key": issue("leaf", pki.keys["p256"], pki.inter.subject, pki.inter_key,
                              False, ["*.tls.test"]),
            "future": issue("leaf", pki.keys["p256"], pki.inter.subject, pki.inter_key,
                            False, ["*.tls.test"], start=NOW + DAY, end=NOW + 2 * DAY),
            "client-auth": issue("leaf", pki.keys["p256"], pki.inter.subject, pki.inter_key,
                                 False, ["*.tls.test"],
                                 extra=[(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)]),
            "critical": issue("leaf", pki.keys["p256"], pki.inter.subject, pki.inter_key,
                              False, ["*.tls.test"],
                              extra=[(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5"), bytes([5, 0])), True)]),
        }
        for label, cert in cls.certs.items():
            (cls.work / f"{label}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (cls.work / "mixed.pem").write_bytes(
            pki.leaves["p256"].public_bytes(serialization.Encoding.PEM) +
            pki.inter.public_bytes(serialization.Encoding.PEM))
        cls.key = cls.work / "key.pem"
        cls.key.write_bytes(pki.keys["p256"].private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    def invoke(self, *args, expected=0, contains=None):
        p = subprocess.run([str(BIN), *map(str, args)], capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, expected, p.stdout + p.stderr)
        if contains:
            self.assertIn(contains, p.stdout)
        return p.stdout

    def pem(self, name):
        return self.work / f"{name}.pem"

    def verify(self, leaf, anchor, host="ok.tls.test", allow=True, distrust=False, expected=0):
        return self.invoke("verify", self.pem(leaf), self.pem(anchor), host,
                           "allow" if allow else "off", "distrust" if distrust else "trust",
                           expected=expected)

    def test_exact_der_only_and_defaults(self):
        self.assertIn("verified 1", self.verify("leaf", "leaf"))
        self.verify("leaf", "leaf", allow=False, expected=2)
        self.verify("same-key", "leaf", expected=2)
        self.verify("untrusted", "leaf", expected=2)
        self.verify("leaf", "root", expected=2)
        self.assertIn("verified 2", self.verify("leaf", "mixed"))
        self.assertIn("verified 2", self.verify("leaf", "mixed", allow=False))

    def test_leaf_checks_still_apply(self):
        for label in ("expired", "future", "client-auth", "critical", "wrong-name"):
            with self.subTest(label=label):
                self.verify(label, label, expected=2)
        self.verify("leaf", "leaf", host="other.test", expected=2)
        self.verify("leaf", "leaf", distrust=True, expected=2)

    def test_config_dup_and_ticket_policy(self):
        self.invoke("policy", self.pem("leaf"), contains="policy checks passed")

    def serve_ssl(self, version, cert="leaf"):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(.1)
        port = listener.getsockname()[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = version
        ctx.load_cert_chain(self.pem(cert), self.key)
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

    def connect(self, anchor, port, host="ok.tls.test", allow=True, staple=False, expected=0, contains=None):
        return self.invoke("connect", self.pem(anchor), port, host,
                           "allow" if allow else "off", "staple" if staple else "no-staple",
                           expected=expected, contains=contains)

    def test_tls12_and_tls13_authentication(self):
        for version, label in ((ssl.TLSVersion.TLSv1_2, "TLSv1.2"),
                               (ssl.TLSVersion.TLSv1_3, "TLSv1.3")):
            with self.subTest(version=version):
                port = self.serve_ssl(version)
                self.connect("leaf", port, contains=f"verified 1 {label}")
                self.connect("mixed", port, contains=f"verified 2 {label}")
                self.connect("leaf", port, allow=False, expected=2)
                self.connect("same-key", port, expected=2)
                self.connect("leaf", port, host="another.test", expected=2)
                self.connect("leaf", port, staple=True, expected=2)

    def test_scripted_peer_still_needs_proof_and_valid_staple(self):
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
                    threading.Thread(target=serve_one, args=(conn, self.pki), daemon=True).start()

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        self.addCleanup(lambda: (stop.set(), worker.join(2)))
        self.connect("leaf", port, host="bad-cv.tls.test", expected=2, contains="CertificateVerify")
        self.connect("no-sign", port, host="ku-no-sign.tls.test", expected=2)
        self.connect("expired", port, host="expired.tls.test", expected=2)
        self.connect("wrong-name", port, host="wrong-host.tls.test", expected=2)
        self.connect("leaf", port, host="staple-other-cert.tls.test", expected=2,
                     contains="without a verified issuer")


if __name__ == "__main__":
    unittest.main()
