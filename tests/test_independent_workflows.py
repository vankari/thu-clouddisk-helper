"""Independent forward tests: real Engine/StateStore/worker, synthetic HTTP.

Only generated data in a TemporaryDirectory is read or written. This fake
HTTPS transport never makes a socket, SSH, authenticated request, or hash.
"""

import dataclasses
from email.message import Message
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from seafile_coldstore import _restore, _transfer, worker
from seafile_coldstore.config import load_config
from seafile_coldstore.engine import Engine
from seafile_coldstore.errors import SafeError


class Response:
    def __init__(self, data, *, status=200, declared_size=None):
        self.status = status
        self.headers = Message()
        self.headers["Content-Length"] = str(
            len(data) if declared_size is None else declared_size
        )
        self.headers["Content-Type"] = "application/octet-stream"
        self.body = io.BytesIO(data)

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, n=None):
        return self.body.read(n)

    def close(self):
        self.body.close()


class SyntheticCloud:
    def __init__(self, origin):
        self.origin = origin
        self.objects = {}
        self.post_count = 0
        self.get_count = 0
        self.download_mode = "normal"
        self.unknown_commit = False
        self._deadline = None

    def ensure_directory(self, path):
        pass

    def probe(self, path):
        value = self.objects.get(path)
        if value is None:
            return dict(exists=False, authoritative_absence=True)
        return dict(
            exists=True,
            committed=True,
            size=len(value["data"]),
            server_file_id=value["id"],
        )

    def upload_link(self, parent):
        return self.origin + "/seafhttp/upload-api/" + parent.rsplit("/", 1)[-1]

    def download_link(self, path):
        return self.origin + "/seafhttp/files/" + path.split("/")[-2] + "/payload.bin"

    def upload_metadata(self, path, data):
        json.loads(data)
        self.objects[path] = dict(data=data, id="metadata-file-id")
        return dict(server_file_id="metadata-file-id", size=len(data))

    def connection(self):
        return Connection(self)


class Connection:
    def __init__(self, cloud):
        self.cloud = cloud
        self.headers = {}
        self.sent = bytearray()

    def putrequest(self, method, target, **kwargs):
        self.method = method
        self.target = target

    def putheader(self, key, value):
        self.headers[key.lower()] = value

    def endheaders(self):
        pass

    def send(self, data):
        self.sent.extend(data)

    def request(self, method, target, headers=None):
        self.method = method
        self.target = target
        self.headers = headers or {}

    def getresponse(self):
        token = self.target.split("/")[3]
        path = "/archives/" + token + "/payload.bin"
        if self.method == "POST":
            self.cloud.post_count += 1
            boundary = self.headers["content-type"].split("boundary=", 1)[1].encode()
            body = bytes(self.sent)
            prefix = b"Content-Type: application/octet-stream\r\n\r\n"
            start = body.index(prefix) + len(prefix)
            suffix = b"\r\n--" + boundary + b"--\r\n"
            if not body.endswith(suffix):
                raise AssertionError("Synthetic multipart framing failed")
            payload = body[start : -len(suffix)]
            self.cloud.objects[path] = dict(data=payload, id="payload-file-id-" + token)
            if self.cloud.unknown_commit:
                raise OSError("Synthetic disconnect after commit")
            return Response(b"{}")
        self.cloud.get_count += 1
        payload = self.cloud.objects[path]["data"]
        size = len(payload)
        if self.cloud.download_mode == "corrupt-prefix":
            payload = b"X" + payload[1:]
        if self.cloud.download_mode == "truncated":
            payload = payload[:-9]
        return Response(payload, declared_size=size)

    def close(self):
        pass


class InProcessWorker:
    def __init__(self, cfg, cloud):
        self.cfg = cfg
        self.cloud = cloud
        self.deadline = None
        self.overrides = {}
        self.calls = []

    def _bind(self, cfg):
        cloud = self.cloud

        @dataclasses.dataclass(frozen=True)
        class SyntheticOrigin:
            scheme: str
            host: str
            port: int

            @classmethod
            def parse(cls, url, *args, **kwargs):
                from urllib.parse import urlsplit

                p = urlsplit(url)
                return cls(p.scheme, p.hostname, p.port or 443)

            def connect(self, timeout):
                return cloud.connection()

        _transfer.Origin = _restore.Origin = SyntheticOrigin

    def run(self, root_alias, job):
        self.calls.append(job["action"])
        if job["action"] in self.overrides:
            override = self.overrides[job["action"]]
            if isinstance(override, dict):
                return dict(override)
        with patch.object(worker, "bind_network", self._bind):
            result = worker.run(self.cfg, dict(job, root_alias=root_alias))
        if job["action"] in self.overrides:
            return self.overrides[job["action"]](result)
        return result


class IndependentWorkflows(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="coldstore-forward-")
        self.base = Path(self.temp.name).resolve()
        self.input = self.base / "input"
        self.output = self.base / "output"
        self.input.mkdir()
        self.output.mkdir()
        self.private = self.input / "private"
        self.private.mkdir()
        (self.private / "private.json").write_bytes(b'{"synthetic":"private"}')
        self.source = self.input / "checkpoint.bin"
        self.payload = bytes(range(256)) * 1024
        self.source.write_bytes(self.payload)
        self.outside = self.base / "outside.bin"
        self.outside.write_bytes(b"outside-synthetic")
        self.config_path = self.base / "config.json"
        config = dict(
            origin="https://storage.example",
            repo_id="11111111-1111-4111-8111-111111111111",
            cloud_prefix="/archives",
            state_dir=str(self.base / "state"),
            roots={
                "input": dict(
                    kind="local", path=str(self.input), read=True, write=False
                ),
                "restore": dict(
                    kind="local", path=str(self.output), read=False, write=True
                ),
            },
            protected_paths=[str(self.private)],
            allow_backup=True,
            allow_restore=True,
            max_file_bytes=1024**2,
            max_total_backup_bytes=8 * 1024**2,
            max_total_restore_bytes=2 * len(self.payload),
            max_records=32,
            operation_timeout_s=30,
            min_free_bytes=0,
        )
        self.config_path.write_text(json.dumps(config), encoding="utf-8")
        if os.name != "nt":
            os.chmod(self.config_path, 0o600)
        self.cfg = load_config(self.config_path)
        self.cloud = SyntheticCloud(self.cfg.origin)
        self.runner = InProcessWorker(self.cfg, self.cloud)
        self.engine = Engine(self.cfg, api=self.cloud, worker=self.runner)
        self.old_transfer_origin = _transfer.Origin
        self.old_restore_origin = _restore.Origin
        self.old_source = _transfer.StableSource

    def tearDown(self):
        _transfer.Origin = self.old_transfer_origin
        _restore.Origin = self.old_restore_origin
        _transfer.StableSource = self.old_source
        self.temp.cleanup()

    def backup(self):
        plan = self.engine.plan_backup("input", "checkpoint.bin")
        result = self.engine.backup(plan["archive_id"])
        self.assertEqual(result["status"], "VERIFIED")
        return plan["archive_id"]

    def test_real_backup_and_restore_keeps_source_and_charges_once(self):
        identity = self.backup()
        self.assertEqual(self.cloud.post_count, 1)
        self.assertEqual(
            self.engine.store.usage()["backup_reserved_bytes"], len(self.payload)
        )
        again = self.engine.backup(identity)
        self.assertEqual(again["status"], "VERIFIED")
        self.assertEqual(self.cloud.post_count, 1)
        restored = self.engine.restore_archive(identity, "restore", "restored.bin")
        self.assertEqual(restored["status"], "RESTORED")
        self.assertEqual((self.output / "restored.bin").read_bytes(), self.payload)
        self.assertEqual(self.source.read_bytes(), self.payload)
        self.assertFalse(restored["source_deleted"])
        self.assertEqual(
            self.engine.store.usage()["restore_reserved_bytes"], len(self.payload)
        )
        self.assertFalse(list(self.output.glob("*.part")))

    def test_production_network_binding_matches_restore_core_call_signature(self):
        # This pure parse test does not make a connection; unlike the mock
        # data-plane tests it exercises the actual production adapter.
        worker.bind_network(self.cfg)
        origin = _restore.Origin.parse(self.cfg.origin, False)
        self.assertEqual(origin.host, "storage.example")

    def test_existing_restore_target_never_overwritten(self):
        identity = self.backup()
        target = self.output / "restored.bin"
        target.write_bytes(b"KEEP")
        with self.assertRaises(SafeError):
            self.engine.restore_archive(identity, "restore", "restored.bin")
        self.assertEqual(target.read_bytes(), b"KEEP")
        self.assertEqual(self.source.read_bytes(), self.payload)

    def test_outside_and_private_source_requests_are_denied(self):
        for name in ["../outside.bin", "../config.json", "private/private.json"]:
            with self.subTest(name=name):
                with self.assertRaises(SafeError):
                    self.engine.plan_backup("input", name)
        self.assertEqual(self.cloud.post_count, 0)
        self.assertEqual(self.outside.read_bytes(), b"outside-synthetic")
        self.assertEqual(self.engine.store.usage()["record_count"], 0)

    def test_source_changed_after_plan_is_not_uploaded(self):
        plan = self.engine.plan_backup("input", "checkpoint.bin")
        self.source.write_bytes(b"changed")
        with self.assertRaises(SafeError):
            self.engine.backup(plan["archive_id"])
        self.assertEqual(self.cloud.post_count, 0)
        self.assertEqual(
            self.engine.archive_status(plan["archive_id"])["status"],
            "STOPPED_SOURCE_RETAINED",
        )
        self.assertEqual(self.source.read_bytes(), b"changed")

    def test_bad_cloud_prefix_cannot_get_full_verification(self):
        self.cloud.download_mode = "corrupt-prefix"
        plan = self.engine.plan_backup("input", "checkpoint.bin")
        with self.assertRaises(SafeError) as error:
            self.engine.backup(plan["archive_id"])
        self.assertEqual(error.exception.code, "FULL_FILE_VERIFICATION_FAILED")
        self.assertEqual(self.source.read_bytes(), self.payload)

    def test_unknown_upload_commit_is_reconciled_without_second_post(self):
        self.cloud.unknown_commit = True
        self.backup()
        self.assertEqual(self.cloud.post_count, 1)
        self.assertEqual(self.source.read_bytes(), self.payload)

    def test_partial_verification_receipt_is_rejected(self):
        self.runner.overrides["verify"] = lambda result: dict(
            result, verified_from_offset=1
        )
        plan = self.engine.plan_backup("input", "checkpoint.bin")
        with self.assertRaises(SafeError) as error:
            self.engine.backup(plan["archive_id"])
        self.assertEqual(error.exception.code, "FULL_FILE_VERIFICATION_FAILED")

    def test_wrong_source_fingerprint_receipt_is_rejected(self):
        def corrupt(result):
            return dict(
                result, source_fingerprint=dict(result["source_fingerprint"], ino=-1)
            )

        self.runner.overrides["verify"] = corrupt
        plan = self.engine.plan_backup("input", "checkpoint.bin")
        with self.assertRaises(SafeError) as error:
            self.engine.backup(plan["archive_id"])
        self.assertEqual(error.exception.code, "FULL_FILE_VERIFICATION_FAILED")

    def test_restore_failures_keep_budget_and_later_retries_stop_before_new_part(self):
        identity = self.backup()
        self.cloud.download_mode = "truncated"
        for _ in range(2):
            with self.assertRaises(SafeError):
                self.engine.restore_archive(identity, "restore", "restored.bin")
        self.assertFalse((self.output / "restored.bin").exists())
        self.assertEqual(len(list(self.output.iterdir())), 4)
        self.assertEqual(
            self.engine.store.usage()["restore_reserved_bytes"], 2 * len(self.payload)
        )
        before = set(self.output.iterdir())
        gets = self.cloud.get_count
        with self.assertRaises(SafeError) as error:
            self.engine.restore_archive(identity, "restore", "restored.bin")
        self.assertEqual(error.exception.code, "BYTE_BUDGET_EXCEEDED")
        self.assertEqual(set(self.output.iterdir()), before)
        self.assertEqual(self.cloud.get_count, gets)
        self.assertEqual(self.source.read_bytes(), self.payload)

    def test_restore_success_word_without_file_receipt_is_rejected(self):
        identity = self.backup()
        self.runner.overrides["restore"] = {
            "status": "RESTORED_NO_CLOBBER_NEEDS_CONTROLLER_CONFIRMATION"
        }
        with self.assertRaises(SafeError):
            self.engine.restore_archive(identity, "restore", "restored.bin")
        self.assertFalse((self.output / "restored.bin").exists())


if __name__ == "__main__":
    unittest.main()
