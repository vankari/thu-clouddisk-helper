"""No external connections or real credential reads: injected DNS/TLS/API only."""

import io
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import time
import unittest
from unittest.mock import patch
from email.message import Message

from seafile_coldstore.api import SeafileAPI
from seafile_coldstore.config import load_config, strict_json
from seafile_coldstore.errors import SafeError
from seafile_coldstore import network as net


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        (self.root / "data").mkdir()
        self.file = self.root / "policy.json"
        self.data = dict(
            origin="https://seafile.example.org",
            repo_id="00000000-0000-4000-8000-000000000001",
            cloud_prefix="/cold",
            state_dir=str(self.root / "state"),
            roots={"data": {"kind": "local", "path": str(self.root / "data")}},
        )

    def tearDown(self):
        self.temp.cleanup()

    def config(self, **change):
        self.data.update(change)
        self.file.write_text(json.dumps(self.data), encoding="utf-8")
        return load_config(self.file)

    def test_safe_defaults_and_immutable_roots(self):
        c = self.config()
        self.assertFalse(c.allow_backup)
        self.assertFalse(c.allow_restore)
        self.assertFalse(c.allow_private_network)
        self.assertFalse(c.roots["data"].read)
        self.assertFalse(c.roots["data"].write)
        self.assertIn(str(self.file), c.protected_paths)
        self.assertIn(str(self.root / "state"), c.protected_paths)
        with self.assertRaises(TypeError):
            c.roots["other"] = c.roots["data"]

    def test_unknown_config_and_credentials_rejected(self):
        for k in ("password", "token", "cookie", "command", "config_path"):
            with self.subTest(k=k):
                data = dict(self.data, **{k: "do-not-log"})
                self.file.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaises(SafeError):
                    load_config(self.file)

    def test_duplicate_nested_keys_rejected(self):
        with self.assertRaises(SafeError):
            strict_json('{"roots":{"a":{"read":true,"read":false}}}')

    def test_config_size_cap(self):
        self.file.write_bytes(b" " * 65537)
        with self.assertRaises(SafeError):
            load_config(self.file)

    def test_invalid_origin_and_prefix(self):
        for value in (
            "http://seafile.example.org",
            "https://user:pass@seafile.example.org",
            "https://seafile.example.org/x",
            "https://seafile.example.org?x=1",
            "https://seafile.example.org:99999",
        ):
            with self.subTest(origin=value), self.assertRaises(SafeError):
                self.config(origin=value)
        self.data["origin"] = "https://seafile.example.org"
        for value in ("/", "/cold/../x", "/cold//x", "/cold/%2e%2e", "relative"):
            with self.subTest(prefix=value), self.assertRaises(SafeError):
                self.config(cloud_prefix=value)

    def test_strict_booleans_limits_and_remote_aliases(self):
        for key, value in [
            ("allow_backup", 1),
            ("max_file_bytes", True),
            ("operation_timeout_s", 7201),
            ("max_records", 0),
            ("token_env", "TOKEN=bad"),
        ]:
            original = dict(self.data)
            with self.subTest(key=key), self.assertRaises(SafeError):
                self.config(**{key: value})
            self.data = original
        spec = {
            "kind": "ssh",
            "ssh_target": "--proxycommand=evil",
            "remote_root_alias": "data",
            "remote_config": "/home/user/policy.json",
        }
        with self.assertRaises(SafeError):
            self.config(roots={"remote": spec})

    def test_snapshot_never_reads_credential_values(self):
        c = self.config()
        with patch.dict(
            os.environ, {"SEAFILE_API_TOKEN": "NEVER_IN_SNAPSHOT"}, clear=True
        ):
            self.assertNotIn("NEVER_IN_SNAPSHOT", json.dumps(c.snapshot()))

    def test_symlink_policy_rejected(self):
        target = self.root / "real"
        target.mkdir()
        alias = self.root / "alias"
        try:
            alias.symlink_to(target, target_is_directory=True)
        except OSError:
            self.skipTest("symlink privileges unavailable")
        with self.assertRaises(SafeError):
            self.config(state_dir=str(alias / "state"))


class NetworkTests(unittest.TestCase):
    def test_origin_credential_redaction_and_private_policy(self):
        for url in (
            "http://host.invalid",
            "https://secret:PASS@host.invalid",
            "https://host.invalid/#SECRET",
            "https://host.invalid\\x",
            "https://host.invalid:0",
        ):
            with self.subTest(url=url), self.assertRaises(SafeError) as e:
                net.Origin.parse(url)
            self.assertNotIn("SECRET", str(e.exception))
            self.assertNotIn("PASS", str(e.exception))

    def test_all_dns_answers_are_checked(self):
        answers = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("8.8.8.8", 443),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", 443),
            ),
        ]
        with (
            patch.object(socket, "getaddrinfo", return_value=answers),
            self.assertRaises(SafeError),
        ):
            net._addresses("public.example", 443, net.Deadline(1), False)

    def test_private_optin_is_explicit(self):
        answers = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", 443),
            )
        ]
        with patch.object(socket, "getaddrinfo", return_value=answers):
            self.assertEqual(
                net._addresses("localhost", 443, net.Deadline(1), True)[0][-1],
                ("127.0.0.1", 443),
            )

    def test_mapped_ipv6_private_is_rejected(self):
        answers = [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("::ffff:127.0.0.1", 443, 0, 0),
            )
        ]
        with (
            patch.object(socket, "getaddrinfo", return_value=answers),
            self.assertRaises(SafeError),
        ):
            net._addresses("public.example", 443, net.Deadline(1), False)

    def test_connect_uses_validated_numeric_address_and_original_sni(self):
        class Sock:
            def settimeout(self, v):
                pass

            def connect(self, address):
                self.address = address

            def close(self):
                pass

        class TLS:
            def wrap_socket(self, sock, server_hostname):
                self.hostname = server_hostname
                return sock

        raw = Sock()
        tls = TLS()
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, ("8.8.8.8", 443))
        ]
        origin = net.Origin.parse("https://files.example.org")
        conn = net.PinnedHTTPSConnection(origin, timeout=2)
        conn._context = tls
        with (
            patch.object(net, "_addresses", return_value=answers),
            patch.object(socket, "socket", return_value=raw),
        ):
            conn.connect()
        self.assertEqual(raw.address, ("8.8.8.8", 443))
        self.assertEqual(tls.hostname, "files.example.org")
        conn.close()

    def test_httpclient_roundtrip_with_deadline_socket(self):
        class Sock:
            def __init__(self):
                self.reply = io.BytesIO(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
                )
                self.sent = bytearray()
                self.closed = False

            def settimeout(self, v):
                pass

            def connect(self, address):
                pass

            def send(self, data):
                self.sent.extend(data)
                return len(data)

            def recv_into(self, buffer):
                data = self.reply.read(len(buffer))
                buffer[: len(data)] = data
                return len(data)

            def close(self):
                self.closed = True

        class TLS:
            verify_mode = ssl.CERT_REQUIRED
            check_hostname = True

            def wrap_socket(self, sock, server_hostname):
                return sock

        raw = Sock()
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, ("8.8.8.8", 443))
        ]
        with (
            patch.object(net, "_addresses", return_value=answers),
            patch.object(socket, "socket", return_value=raw),
            patch.object(net.ssl, "create_default_context", return_value=TLS()),
        ):
            reply = net.request(
                net.Origin.parse("https://files.example.org"), "GET", "/metadata"
            )
        self.assertEqual(reply.body, b"abc")
        self.assertTrue(raw.closed)
        self.assertIn(b"Host: files.example.org\r\n", raw.sent)

    def test_deadline_reader_stops_slow_progress(self):
        class Sock:
            def settimeout(self, v):
                pass

            def recv_into(self, b):
                b[:1] = b"x"
                return 1

            def close(self):
                pass

        d = net.Deadline(1)
        s = net._DeadlineSocket(Sock(), d)
        reader = s.makefile("rb")
        d.end = time.monotonic() - 1
        with self.assertRaises(SafeError):
            reader.read(1)
        reader.close()
        s.close()

    def test_bounded_response_and_no_redirects(self):
        class Reply:
            def __init__(self, status, headers, body):
                self.status = status
                self.headers = Message()
                self.body = body
                for key, value in headers:
                    self.headers[key] = value

            def getheaders(self):
                return list(self.headers.items())

            def getheader(self, key, default=None):
                return self.headers.get(key, default)

            def read(self, n):
                return self.body[:n]

            def close(self):
                pass

        class Connection:
            def __init__(self, reply):
                self.reply = reply

            def request(self, *a, **kw):
                pass

            def getresponse(self):
                return self.reply

            def close(self):
                pass

        origin = net.Origin.parse("https://seafile.example.org")
        cases = [
            Reply(302, [("Location", "https://elsewhere.invalid/SECRET")], b""),
            Reply(200, [("Content-Length", "50")], b"x"),
            Reply(200, [("Content-Length", "1"), ("Content-Length", "1")], b"x"),
            Reply(
                200, [("Content-Length", "1"), ("Transfer-Encoding", "chunked")], b"x"
            ),
            Reply(200, [("Content-Encoding", "gzip")], b"x"),
            Reply(200, [], b"x" * 11),
        ]
        for reply in cases:
            with (
                self.subTest(headers=reply.getheaders()),
                patch.object(
                    net, "PinnedHTTPSConnection", return_value=Connection(reply)
                ),
                self.assertRaises(SafeError) as e,
            ):
                net.request(origin, "GET", "/", max_bytes=10)
            self.assertNotIn("SECRET", str(e.exception))
        good = Reply(200, [("Content-Length", "3")], b"abc")
        with patch.object(net, "PinnedHTTPSConnection", return_value=Connection(good)):
            self.assertEqual(net.request(origin, "GET", "/", max_bytes=3).body, b"abc")

    def test_worker_origin_binding_ignores_loopback_flag_and_uses_full_budget(self):
        from seafile_coldstore import worker

        old_transfer, old_restore = worker._transfer.Origin, worker._restore.Origin
        self.addCleanup(setattr, worker._transfer, "Origin", old_transfer)
        self.addCleanup(setattr, worker._restore, "Origin", old_restore)

        class Policy:
            allow_private_network = False
            operation_timeout_s = 900

        worker.bind_network(Policy())
        bound = worker._transfer.Origin
        self.assertEqual(
            bound.parse("https://public.example"),
            bound.parse("https://public.example:443"),
        )
        with self.assertRaises(SafeError):
            bound.parse("http://127.0.0.1", test_loopback=True)
        with patch.object(net.Origin, "connect", return_value="connection") as connect:
            self.assertEqual(
                bound.parse("https://public.example").connect(60), "connection"
            )
            self.assertGreater(connect.call_args.args[0], 800)


class APITests(unittest.TestCase):
    config = ConfigTests.config
    tearDown = ConfigTests.tearDown

    def setUp(self):
        ConfigTests.setUp(self)
        self.cfg = self.config(allow_backup=True, allow_restore=True)
        self.env = patch.dict(
            os.environ, {"SEAFILE_API_TOKEN": "FAKE_TEST_TOKEN"}, clear=True
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.api = SeafileAPI(self.cfg)

    def test_credential_header_injection_rejected(self):
        with (
            patch.dict(
                os.environ, {"SEAFILE_API_TOKEN": "x\r\nHeader: bad"}, clear=True
            ),
            self.assertRaises(SafeError),
        ):
            SeafileAPI(self.cfg)

    def test_cloud_prefix_and_link_boundaries(self):
        with self.assertRaises(SafeError):
            self.api.probe("/other/a")
        for url, action in [
            ("https://other.example.org/seafhttp/files/token/a", "download"),
            ("https://seafile.example.org/api2/repos/x", "upload"),
            ("https://seafile.example.org/seafhttp/files/token/%2fetc", "download"),
        ]:
            with self.subTest(url=url), self.assertRaises(SafeError):
                net.validate_link(url, self.cfg, action)
        net.validate_link(
            "https://seafile.example.org/seafhttp/files/token/file%20name.pt",
            self.cfg,
            "download",
        )

    def test_probe_filters_unrelated_names_and_no_raw_error(self):
        response = net.Response(
            200,
            {},
            json.dumps(
                [
                    dict(name="a", type="file", size=3, id="version1"),
                    dict(name="ignored-secret", type="file", size=4, id="version2"),
                ]
            ).encode(),
        )
        with patch.object(net, "request", return_value=response):
            self.assertEqual(
                self.api.probe("/cold/a"),
                dict(exists=True, committed=True, size=3, server_file_id="version1"),
            )
        with patch.object(
            net, "request", return_value=net.Response(403, {}, b"SECRET_PRIVATE_BODY")
        ):
            with self.assertRaises(SafeError) as e:
                self.api.probe("/cold/a")
            self.assertNotIn("SECRET", str(e.exception))

    def test_data_request_never_carries_api_credentials(self):
        calls = []
        uploaded = [False]

        def fake(origin, method, target, **kw):
            calls.append((method, target, kw.get("headers", {})))
            if "/dir/" in target:
                rows = (
                    [dict(name="meta.json", type="file", size=3, id="v1")]
                    if uploaded[0]
                    else []
                )
                return net.Response(200, {}, json.dumps(rows).encode())
            if "/upload-link/" in target:
                return net.Response(
                    200, {}, b'"https://seafile.example.org/seafhttp/upload-api/token"'
                )
            if method == "POST":
                uploaded[0] = True
                return net.Response(200, {}, b"[]")
            if "/api2/" in target:
                return net.Response(
                    200,
                    {},
                    b'"https://seafile.example.org/seafhttp/files/token/meta.json"',
                )
            return net.Response(200, {}, b"abc")

        with patch.object(net, "request", side_effect=fake):
            result = self.api.upload_metadata("/cold/meta.json", b"abc")
        self.assertEqual(result["server_file_id"], "v1")
        for method, target, headers in calls:
            if target.startswith("/seafhttp/"):
                self.assertNotIn("Authorization", headers)
                self.assertNotIn("Cookie", headers)

    def test_unknown_post_commit_is_reconciled_without_second_post(self):
        calls = []
        uploaded = [False]

        def fake(origin, method, target, **kw):
            calls.append(method)
            if "/dir/" in target:
                return net.Response(
                    200,
                    {},
                    json.dumps(
                        [dict(name="m", type="file", size=1, id="v1")]
                        if uploaded[0]
                        else []
                    ).encode(),
                )
            if "/upload-link/" in target:
                return net.Response(
                    200, {}, b'"https://seafile.example.org/seafhttp/upload-api/token"'
                )
            if method == "POST":
                uploaded[0] = True
                raise SafeError("HTTP_TRANSPORT_FAILED")
            if "/api2/" in target:
                return net.Response(
                    200, {}, b'"https://seafile.example.org/seafhttp/files/token/m"'
                )
            return net.Response(200, {}, b"x")

        with patch.object(net, "request", side_effect=fake):
            self.api.upload_metadata("/cold/m", b"x")
        self.assertEqual(calls.count("POST"), 1)

    def test_status_contains_no_secret(self):
        self.assertNotIn("FAKE_TEST_TOKEN", json.dumps(self.api.status()))

    def test_session_write_requires_csrf_without_network_post(self):
        env = {"SEAFILE_SESSION_ID": "FAKE_SESSION"}
        with patch.dict(os.environ, env, clear=True):
            api = SeafileAPI(self.cfg)
        calls = []

        def fake(origin, method, target, **kw):
            calls.append((method, kw.get("headers", {})))
            return net.Response(200, {}, b"[]")

        with (
            patch.object(net, "request", side_effect=fake),
            self.assertRaises(SafeError) as e,
        ):
            api.ensure_directory("/cold")
        self.assertEqual(str(e.exception), "CSRF_TOKEN_REQUIRED")
        self.assertEqual([x[0] for x in calls], ["GET"])


if __name__ == "__main__":
    unittest.main()
