"""Exact wire-order TLS certificate evidence, including rejected handshakes.

    IYI_PATH=src iyi build --release bench/std_tls_certificate_evidence_exercise.iyi -o /tmp/evidence
    python3 bench/std_tls_certificate_evidence_exercise.py /tmp/evidence -v

Synthetic local-only PKI and protocol faults, no external hosts or trust.
"""
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives import serialization
from std_tls_server import Pki, issue, NOW, DAY, serve_one

BIN = pathlib.Path(sys.argv.pop(1)).resolve()


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = pathlib.Path(temp.name)
        cls.pki = Pki()
        pki = cls.pki
        direct = issue("direct leaf", pki.keys["p256"], pki.root.subject,
                       pki.root_key, False, ["*.tls.test"])
        future = issue("future leaf", pki.keys["p256"], pki.inter.subject,
                       pki.inter_key, False, ["*.tls.test"],
                       start=NOW + DAY, end=NOW + 2 * DAY)
        cls.files = {}
        for label, sequence in {
            "root": [pki.root], "direct": [direct], "direct-verified": [direct, pki.root],
            "chain": [pki.leaves["p256"], pki.inter],
            "verified": [pki.leaves["p256"], pki.inter, pki.root],
            "wrong-host": [pki.wrong_host, pki.inter],
            "expired": [pki.expired, pki.inter], "future": [future, pki.inter],
            "untrusted": [pki.untrusted, pki.inter],
        }.items():
            path = cls.work / (label + ".pem")
            path.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in sequence))
            cls.files[label] = path
        cls.key = cls.work / "key.pem"
        cls.key.write_bytes(pki.keys["p256"].private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    def invoke(self, port, host, presented, verified, *, resume=False, contains=None):
        p = subprocess.run([str(BIN), str(self.files["root"]), str(port), host,
                            str(self.files[presented]) if presented != "-" else "-",
                            str(self.files[verified]) if verified != "fail" else "fail",
                            "resume" if resume else "no-resume"],
                           capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        if contains:
            self.assertIn(contains, p.stdout)

    def serve(self, version=None, cert=None):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(.1)
        port = listener.getsockname()[1]
        ctx = None
        if version:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ctx.maximum_version = version
            ctx.load_cert_chain(self.files[cert], self.key)
        stop = threading.Event()

        def run():
            with listener:
                while not stop.is_set():
                    try:
                        conn, _ = listener.accept()
                    except TimeoutError:
                        continue
                    if ctx is None:
                        threading.Thread(target=serve_one, args=(conn, self.pki), daemon=True).start()
                    else:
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

    def test_exact_presented_vs_verified_path_both_versions(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for chain, path in (("direct", "direct-verified"), ("chain", "verified")):
                with self.subTest(version=version, chain=chain):
                    self.invoke(self.serve(version, chain), "ok.tls.test", chain, path)

    def test_rejected_certificates_keep_complete_evidence(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for cert, host in (("chain", "other.test"), ("expired", "ok.tls.test"),
                               ("future", "ok.tls.test"), ("untrusted", "ok.tls.test")):
                with self.subTest(version=version, cert=cert):
                    self.invoke(self.serve(version, cert), host, cert, "fail", contains="not trusted")

    def test_scripted_proof_and_later_failures(self):
        port = self.serve()
        for host, message in (("bad-cv", "CertificateVerify"),
                              ("bad-finished", "Finished does not match"),
                              ("tls12-evidence-bad-ske", "ServerKeyExchange"),
                              ("tls12-evidence-bad-finished", "Finished does not match")):
            with self.subTest(host=host):
                self.invoke(port, host + ".tls.test", "chain", "fail", contains=message)

    def test_incomplete_or_pre_certificate_has_no_evidence(self):
        port = self.serve()
        for host in ("alert", "bad-record-mac", "cert-many", "cert-empty",
                     "evidence-malformed", "tls12-evidence-malformed"):
            with self.subTest(host=host):
                self.invoke(port, host + ".tls.test", "-", "fail")

    def test_resumption_does_not_invent_new_presented_chain(self):
        self.invoke(self.serve(), "resume.tls.test", "chain", "verified", resume=True)


if __name__ == "__main__":
    unittest.main()
