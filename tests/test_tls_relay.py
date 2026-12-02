"""Real TLS + isolated sender/receiver subprocesses, exclusively on loopback.

The optional cryptography dependency creates an ephemeral fixture CA/cert.
No generated keys, launchers, receipts or absolute machine paths are committed.
"""

from __future__ import annotations

import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from seafile_coldstore.config import load_config
from seafile_coldstore.transport import WorkerClient

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    HAS_CERT_BUILDER = True
except ImportError:
    HAS_CERT_BUILDER = False


def write_certificates(directory):
    """Sign only ephemeral test certificates; never hash research contents."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic relay test CA")]
    )
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = directory / "ca.pem"
    cert_path = directory / "server.pem"
    key_path = directory / "server-key.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    if os.name != "nt":
        os.chmod(key_path, 0o600)
    return ca_path, cert_path, key_path


class TLSHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests_seen.append((self.path, self.headers.get("User-Agent")))
        data = self.server.payload
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Connection", "close")
        if self.server.extra_byte:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            for offset in range(0, len(data), 65536):
                chunk = data[offset : offset + 65536]
                if self.server.extra_byte:
                    self.wfile.write(("%x\r\n" % len(chunk)).encode() + chunk + b"\r\n")
                else:
                    self.wfile.write(chunk)
            if self.server.extra_byte:
                self.wfile.write(b"1\r\n!\r\n0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass
        self.close_connection = True


class LocalFixtureRelay(WorkerClient):
    """Only transport destination selection changes; Capture/deadlines are real."""

    def __init__(self, cfg, config_path, remote_config_path, launcher):
        super().__init__(cfg, config_path)
        self.remote_config_path = remote_config_path
        self.launcher = launcher

    def local_args(self, mode=None):
        args = [sys.executable, "-I", str(self.launcher), "--config", self.config_path]
        if mode:
            args.append(mode)
        return args

    def args(self, root, mode=None):
        # Replaces SSH with another isolated local worker, not with a fake
        # receiver or an in-process call. No SSH executable is invoked.
        args = [
            sys.executable,
            "-I",
            str(self.launcher),
            "--config",
            str(self.remote_config_path),
        ]
        if mode:
            args.append(mode)
        return args


@unittest.skipUnless(
    HAS_CERT_BUILDER, "Optional cryptography fixture dependency not installed"
)
class RealTLSRelayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="coldstore-tls-relay-")
        self.base = Path(self.temp.name).resolve()
        self.output = self.base / "output"
        self.output.mkdir()
        self.payload = bytes(range(256)) * 8192 + b"bounded-relay-tail"
        ca, certificate, key = write_certificates(self.base)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), TLSHandler)
        self.server.daemon_threads = True
        self.server.payload = self.payload
        self.server.extra_byte = False
        self.server.requests_seen = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        origin = "https://127.0.0.1:" + str(self.server.server_address[1])
        common = dict(
            origin=origin,
            repo_id="11111111-1111-4111-8111-111111111111",
            cloud_prefix="/archives",
            allow_private_network=True,
            allow_restore=True,
            max_file_bytes=4 * 1024**2,
            max_total_restore_bytes=4 * 1024**2,
            max_records=8,
            operation_timeout_s=20,
            min_free_bytes=0,
        )
        local = dict(
            common,
            state_dir=str(self.base / "local-state"),
            roots={
                "remote_output": dict(
                    kind="ssh",
                    write=True,
                    ssh_target="synthetic-fixture",
                    remote_root_alias="output",
                    remote_python="/usr/bin/python3",
                    remote_config="/private/fixture.json",
                )
            },
        )
        remote = dict(
            common,
            state_dir=str(self.base / "remote-state"),
            roots={"output": dict(kind="local", path=str(self.output), write=True)},
        )
        self.local_path = self.base / "local.json"
        self.remote_path = self.base / "remote.json"
        self.local_path.write_text(json.dumps(local), encoding="utf-8")
        self.remote_path.write_text(json.dumps(remote), encoding="utf-8")
        if os.name != "nt":
            os.chmod(self.local_path, 0o600)
            os.chmod(self.remote_path, 0o600)
        self.cfg = load_config(self.local_path)
        # The temporary launcher trusts the fixture CA in addition to normal
        # system CAs; CERT_REQUIRED and hostname verification remain enabled.
        source = Path(__file__).resolve().parents[1] / "src"
        self.launcher = self.base / "fixture_worker.py"
        script = """import os,ssl,sys
sys.path.insert(0, PACKAGE_SOURCE)
for key in ('SEAFILE_API_TOKEN','SEAFILE_SESSION_ID','SEAFILE_CSRF_TOKEN'):
    assert key not in os.environ
assert 'SSL_CERT_FILE' not in os.environ
original_context=ssl.create_default_context
def fixture_context(*args,**kwargs):
    context=original_context(*args,**kwargs)
    context.load_verify_locations(cafile=FIXTURE_CA)
    # Match Python 3.13's strict X.509 default on older supported Pythons too.
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    assert context.check_hostname and context.verify_mode==ssl.CERT_REQUIRED
    assert context.verify_flags & ssl.VERIFY_X509_STRICT
    return context
ssl.create_default_context=fixture_context
from seafile_coldstore.worker import main
raise SystemExit(main())
""".replace("PACKAGE_SOURCE", repr(str(source))).replace("FIXTURE_CA", repr(str(ca)))
        self.launcher.write_text(script, encoding="utf-8")
        self.client = LocalFixtureRelay(
            self.cfg, self.local_path, self.remote_path, self.launcher
        )
        archive_id = "a" * 32
        self.job = dict(
            action="restore",
            root_alias="remote_output",
            relative_path="restored.bin",
            archive_id=archive_id,
            operation_id="b" * 32,
            cloud_path="/archives/" + archive_id + "/payload.bin",
            size=len(self.payload),
            server_file_id="synthetic-file-id",
            link=origin + "/seafhttp/files/synthetic-capability/payload.bin",
        )

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def run_relay(self):
        # Clean worker environments must remove these synthetic sentinels.
        with patch.dict(
            os.environ,
            {
                "SEAFILE_API_TOKEN": "synthetic-not-forwarded",
                "SEAFILE_SESSION_ID": "synthetic-not-forwarded",
                "SEAFILE_CSRF_TOKEN": "synthetic-not-forwarded",
                "SSL_CERT_FILE": "synthetic-not-used",
            },
        ):
            return self.client.relay("remote_output", self.job)

    def test_real_verified_tls_pipe_and_no_clobber_commit(self):
        result = self.run_relay()
        self.assertEqual(
            result["status"], "RESTORED_NO_CLOBBER_NEEDS_CONTROLLER_CONFIRMATION"
        )
        self.assertEqual(result["restored_size"], len(self.payload))
        target = self.output / "restored.bin"
        self.assertEqual(target.read_bytes(), self.payload)
        self.assertEqual(list(self.output.iterdir()), [target])
        self.assertEqual(len(self.server.requests_seen), 1)
        self.assertTrue(self.server.requests_seen[0][1].startswith("SeafileColdstore/"))
        ledger = json.loads(
            (self.base / "remote-state/_budget.json").read_text(encoding="utf-8")
        )
        self.assertEqual(sum(ledger["restore"].values()), len(self.payload))

    def test_extra_chunked_byte_withholds_marker_and_never_commits(self):
        self.server.extra_byte = True
        result = self.run_relay()
        self.assertEqual(result["status"], "RELAY_INCOMPLETE")
        self.assertEqual(result["receiver_status"], "RELAY_NOT_COMMITTED")
        self.assertFalse((self.output / "restored.bin").exists())
        entries = list(self.output.iterdir())
        self.assertEqual(len(entries), 2)
        part = [p for p in entries if p.name.endswith(".part")][0]
        self.assertEqual(part.read_bytes(), self.payload)
        self.assertEqual(len(self.server.requests_seen), 1)


if __name__ == "__main__":
    unittest.main()
