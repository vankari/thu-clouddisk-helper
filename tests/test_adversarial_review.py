"""Independent endpoint abuse tests using only synthetic files and mock workers."""

import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import dataclasses
from unittest.mock import patch

from seafile_coldstore.config import load_config
from seafile_coldstore.engine import Engine
from seafile_coldstore.errors import SafeError
from seafile_coldstore.mcp_server import dispatch


class AdversarialReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="coldstore-review-")
        self.base = Path(self.temp.name).resolve()
        (self.base / "data").mkdir()
        self.policy = self.base / "policy.json"
        self.policy.write_text(
            json.dumps(
                dict(
                    origin="https://seafile.example.org",
                    repo_id="00000000-0000-4000-8000-000000000001",
                    cloud_prefix="/cold",
                    state_dir=str(self.base / "state"),
                    roots={
                        "data": dict(
                            kind="local",
                            path=str(self.base / "data"),
                            read=True,
                            write=True,
                        )
                    },
                    allow_backup=True,
                    allow_restore=True,
                    max_file_bytes=16,
                    max_total_backup_bytes=8,
                    max_total_restore_bytes=8,
                )
            ),
            encoding="utf-8",
        )
        self.cfg = load_config(self.policy)
        self.source = {
            "status": "SOURCE_INSPECTED",
            "size": 4,
            "allocated_bytes": 4,
            "fingerprint": dict(
                dev=1, ino=2, size=4, mtime_ns=1, ctime_ns=1, mode=33152, nlink=1
            ),
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_retrying_same_archive_cannot_bypass_transfer_budget(self):
        source = self.source

        class Worker:
            uploads = 0

            def run(self, alias, job):
                if job["action"] == "inspect":
                    return source
                self.uploads += 1
                return {"status": "UNKNOWN_COMMIT"}

        class API:
            def ensure_directory(self, path):
                pass

            def probe(self, path):
                return dict(exists=False, authoritative_absence=True)

            def upload_link(self, path):
                return "https://seafile.example.org/seafhttp/upload-api/FAKE"

        worker = Worker()
        engine = Engine(self.cfg, api=API(), worker=worker)
        identity = engine.plan_backup("data", "a.pt")["archive_id"]
        codes = []
        for _ in range(3):
            try:
                engine.backup(identity)
            except SafeError as error:
                codes.append(error.code)
        self.assertEqual(
            worker.uploads,
            2,
            "each external retry must consume a fresh 4-byte attempt reservation",
        )
        self.assertEqual(engine.store.usage()["backup_reserved_bytes"], 8)
        self.assertIn("BYTE_BUDGET_EXCEEDED", codes)

    def test_inspection_is_serialized_before_spawning_another_worker(self):
        started = threading.Event()
        release = threading.Event()
        source = self.source

        class Worker:
            calls = 0

            def run(self, alias, job):
                self.calls += 1
                if self.calls == 1:
                    started.set()
                    release.wait(3)
                return source

        worker = Worker()
        engine = Engine(self.cfg, worker=worker)
        failures = []

        def inspect():
            try:
                engine.inspect_file("data", "a.pt")
            except Exception as error:
                failures.append(error)

        thread = threading.Thread(target=inspect)
        thread.start()
        self.assertTrue(started.wait(1))
        code = None
        try:
            try:
                engine.inspect_file("data", "a.pt")
            except SafeError as error:
                code = error.code
        finally:
            release.set()
            thread.join(3)
        self.assertEqual(
            worker.calls,
            1,
            "unbounded concurrent inspect calls must not spawn more workers",
        )
        self.assertEqual(code, "STATE_BUSY")
        self.assertFalse(failures)

    def test_mcp_rejects_policy_and_secret_argument_injection(self):
        class EngineSpy:
            calls = 0

            def status(self):
                self.calls += 1
                return {"status": "READY"}

        spy = EngineSpy()
        for extra in (
            "origin",
            "allowed_root",
            "link",
            "config",
            "password",
            "token",
            "command",
            "program",
        ):
            with self.subTest(extra=extra), self.assertRaises(SafeError) as caught:
                dispatch(spy, "storage_status", {extra: "FAKE_PRIVATE_VALUE"})
            self.assertNotIn("FAKE_PRIVATE_VALUE", str(caught.exception))
        self.assertEqual(spy.calls, 0)

    def test_custom_credential_environment_is_not_forwarded(self):
        from seafile_coldstore.transport import clean_environment

        cfg = dataclasses.replace(self.cfg, token_env="HOME")
        with patch.dict(
            os.environ,
            {
                "HOME": "FAKE_TOKEN_SECRET",
                "PATH": "fake-bin",
                "PYTHONPATH": "FAKE_STARTUP",
                "HTTPS_PROXY": "FAKE_PROXY",
            },
            clear=True,
        ):
            cleaned = clean_environment(cfg)
        self.assertEqual(cleaned, {"PATH": "fake-bin"})

    def test_unknown_worker_exception_never_persists_capability(self):
        source = self.source
        link = "https://seafile.example.org/seafhttp/upload-api/CAPABILITY_DO_NOT_LOG"

        class Worker:
            def run(self, alias, job):
                if job["action"] == "inspect":
                    return source
                raise RuntimeError(link)

        class API:
            def ensure_directory(self, path):
                pass

            def probe(self, path):
                return dict(exists=False, authoritative_absence=True)

            def upload_link(self, path):
                return link

        engine = Engine(self.cfg, api=API(), worker=Worker())
        identity = engine.plan_backup("data", "a.pt")["archive_id"]
        with self.assertRaises(SafeError) as caught:
            engine.backup(identity)
        self.assertNotIn("CAPABILITY_DO_NOT_LOG", str(caught.exception))
        for path in self.cfg.state_dir.glob("*.json"):
            self.assertNotIn("CAPABILITY_DO_NOT_LOG", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
