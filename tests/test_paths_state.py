"""Generated local files only; no SSH, credentials or external network."""

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import uuid

from seafile_coldstore.errors import SafeError
from seafile_coldstore.paths import (
    check_source,
    open_source,
    resolve_local,
    stat_source,
    validate_relative,
)
from seafile_coldstore.state import MAX_RECORD_BYTES, StateStore


class FilesystemTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="coldstore-fs-")
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "data"
        self.root.mkdir()
        self.protected = self.root / "protected"
        self.protected.mkdir()
        self.state = self.base / "state"
        self.config_file = self.base / "config.json"
        self.config_file.write_text("{}", encoding="utf-8")
        self.cfg = SimpleNamespace(
            roots={
                "data": SimpleNamespace(
                    kind="local", path=self.root, read=True, write=True
                )
            },
            protected_paths=(self.protected,),
            state_dir=self.state,
            config_path=self.config_file,
            max_records=8,
            max_file_bytes=1024,
            max_total_backup_bytes=1024,
            max_total_restore_bytes=1024,
            min_free_bytes=0,
        )

    def tearDown(self):
        self.temp.cleanup()

    def assertCode(self, code, call):
        with self.assertRaises(SafeError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def test_relative_rejects_traversal_aliases_and_devices(self):
        invalid = [
            "",
            "/x",
            "a//b",
            "a/./b",
            "a/../b",
            "../x",
            "a/",
            "\\\\host\\x",
            "C:/x",
            "c:x",
            "a\\b",
            "x:stream",
            "x\0",
            "x\n",
            "x\x85",
            "x.",
            "x ",
            "CON",
            "con.txt",
            "COM1.log",
            "LPT9",
            "COM¹",
            "NUL .txt",
            "CONIN$",
            "a" * 1025,
            "a" * 256,
            "\ud800",
        ]
        for value in invalid:
            with self.subTest(value=repr(value)):
                self.assertCode(
                    "INVALID_RELATIVE_PATH", lambda: validate_relative(value)
                )

    def test_relative_accepts_unicode_and_nested_names(self):
        for value in ["weights/a.pt", ".metadata.json", "组1/状态.pt", "a..b/file.bin"]:
            self.assertEqual(validate_relative(value), value)

    def test_read_open_and_source_mutation(self):
        source = self.root / "file.bin"
        source.write_bytes(b"known data")
        self.assertEqual(resolve_local(self.cfg, "data", "file.bin"), source)
        expected = stat_source(source)
        with open_source(self.cfg, "data", "file.bin") as handle:
            self.assertEqual(handle.read(), b"known data")
        source.write_bytes(b"changed")
        self.assertCode("SOURCE_CHANGED", lambda: check_source(source, expected))

    def test_rejects_unknown_or_disabled_roots(self):
        self.assertCode(
            "UNKNOWN_ROOT", lambda: resolve_local(self.cfg, "elsewhere", "file")
        )
        self.cfg.roots["data"].read = False
        self.assertCode(
            "ROOT_PERMISSION_DENIED", lambda: resolve_local(self.cfg, "data", "file")
        )
        self.cfg.roots["data"].write = False
        self.assertCode(
            "ROOT_PERMISSION_DENIED",
            lambda: resolve_local(self.cfg, "data", "file", True),
        )

    def test_protected_state_and_config(self):
        self.cfg.roots["wide"] = SimpleNamespace(
            kind="local", path=self.base, read=True, write=True
        )
        secret = self.protected / "keep.pt"
        secret.write_bytes(b"protected")
        self.assertCode(
            "PROTECTED_PATH",
            lambda: resolve_local(self.cfg, "data", "protected/keep.pt"),
        )
        self.assertCode(
            "PROTECTED_PATH",
            lambda: resolve_local(self.cfg, "data", "PROTECTED/new.pt", True),
        )
        self.assertCode(
            "PROTECTED_PATH",
            lambda: resolve_local(self.cfg, "wide", "state/new.json", True),
        )
        self.assertCode(
            "PROTECTED_PATH", lambda: resolve_local(self.cfg, "wide", "config.json")
        )

    def test_write_no_clobber_and_parent_must_exist(self):
        target = self.root / "new.bin"
        self.assertEqual(resolve_local(self.cfg, "data", "new.bin", True), target)
        target.write_bytes(b"keep")
        self.assertCode(
            "TARGET_EXISTS", lambda: resolve_local(self.cfg, "data", "new.bin", True)
        )
        self.assertCode(
            "PATH_UNAVAILABLE",
            lambda: resolve_local(self.cfg, "data", "missing/new.bin", True),
        )
        self.assertEqual(target.read_bytes(), b"keep")

    def test_single_link_source_only(self):
        source = self.root / "a"
        source.write_bytes(b"synthetic")
        try:
            os.link(source, self.root / "b")
        except OSError:
            self.skipTest("Hardlink creation unavailable")
        self.assertCode(
            "SOURCE_NOT_SINGLE_REGULAR_FILE",
            lambda: resolve_local(self.cfg, "data", "b"),
        )

    def test_symlink_source_or_parent_rejected(self):
        source = self.root / "real"
        source.write_bytes(b"synthetic")
        try:
            (self.root / "alias").symlink_to(source)
        except OSError:
            self.skipTest("Symlink creation requires Windows developer mode/privilege")
        self.assertCode(
            "PATH_ALIAS_REJECTED", lambda: resolve_local(self.cfg, "data", "alias")
        )

    def test_filesystem_root_rejected(self):
        self.cfg.roots["bad"] = SimpleNamespace(
            kind="local", path=Path(self.base.anchor), read=True, write=True
        )
        self.assertCode(
            "UNSAFE_ROOT", lambda: resolve_local(self.cfg, "bad", "synthetic")
        )

    def test_worker_rejects_untrusted_root_and_resume_arguments(self):
        from seafile_coldstore.worker import run

        for injected in [
            {"allowed_root": str(self.base)},
            {"resume": {"offset": 1}},
            {"destination": str(self.base / "outside")},
        ]:
            job = dict(
                action="inspect",
                root_alias="data",
                relative_path="file.bin",
                **injected,
            )
            self.assertCode("UNKNOWN_ARGUMENT", lambda: run(self.cfg, job))

    def test_worker_bad_link_creates_no_part_or_budget_state(self):
        from seafile_coldstore.worker import run

        self.cfg.origin = "https://storage.example"
        self.cfg.cloud_prefix = "/archives"
        self.cfg.allow_private_network = False
        job = dict(
            action="restore",
            root_alias="data",
            relative_path="new.bin",
            operation_id="1" * 32,
            archive_id="2" * 32,
            cloud_path="/archives/" + "2" * 32 + "/payload.bin",
            size=1,
            server_file_id="synthetic-id",
            link="https://other.invalid/seafhttp/files/token/payload.bin",
        )
        before = set(self.root.iterdir())
        for _ in range(3):
            self.assertCode("LINK_ORIGIN_REJECTED", lambda: run(self.cfg, job))
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertFalse(self.state.exists())

    def test_create_load_update_and_reentrant_transaction(self):
        store = StateStore(self.cfg)
        with store.transaction():
            record_id = store.create({"stage": "planned"})
            self.assertEqual(store.load(record_id), {"stage": "planned"})
            store.update(record_id, {"stage": "verified"})
        self.assertEqual(StateStore(self.cfg).load(record_id), {"stage": "verified"})
        self.assertEqual(store.records(), [{"id": record_id, "stage": "verified"}])
        self.assertEqual(store.usage()["record_count"], 1)

    def test_private_posix_modes(self):
        store = StateStore(self.cfg)
        record_id = store.create({"x": 1})
        if os.name == "nt":
            self.skipTest("Windows privacy relies on operator-managed ACLs")
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE((self.state / (record_id + ".json")).stat().st_mode), 0o600
        )
        os.chmod(self.state / (record_id + ".json"), 0o644)
        self.assertCode("STATE_NOT_PRIVATE", lambda: store.load(record_id))

    def test_state_id_limits_and_record_bound(self):
        store = StateStore(self.cfg)
        for record_id in ["../x", "x" * 32, "A" * 32, str(uuid.uuid4()), None]:
            self.assertCode("INVALID_STATE_ID", lambda: store.load(record_id))
        self.assertCode(
            "STATE_RECORD_TOO_LARGE",
            lambda: store.create({"x": "a" * MAX_RECORD_BYTES}),
        )
        self.assertEqual(store.usage()["record_count"], 0)

    def test_duplicate_keys_and_nonfinite_refused(self):
        store = StateStore(self.cfg)
        record_id = store.create({"x": 1})
        record = self.state / (record_id + ".json")
        record.write_bytes(b'{"x":1,"x":2}')
        self.assertCode("STATE_DUPLICATE_KEY", lambda: store.load(record_id))
        record.write_bytes(b'{"x":NaN}')
        self.assertCode("STATE_INVALID_JSON", lambda: store.load(record_id))
        self.assertCode(
            "STATE_INVALID_RECORD", lambda: store.create({"x": float("nan")})
        )
        self.assertCode(
            "STATE_INVALID_RECORD", lambda: store.create({1: "a", "1": "b"})
        )

    def test_state_hardlinks_refused(self):
        store = StateStore(self.cfg)
        record_id = store.create({"x": 1})
        record = self.state / (record_id + ".json")
        try:
            os.link(record, self.base / "record-link")
        except OSError:
            self.skipTest("Hardlink creation unavailable")
        self.assertCode("UNSAFE_STATE_FILE", lambda: store.load(record_id))

    def test_state_symlink_refused(self):
        store = StateStore(self.cfg)
        record_id = store.create({"x": 1})
        another = self.base / "outside.json"
        another.write_bytes(b"{}")
        record = self.state / (record_id + ".json")
        record.unlink()
        try:
            record.symlink_to(another)
        except OSError:
            self.skipTest("Symlink creation requires Windows developer mode/privilege")
        with self.assertRaises(SafeError):
            store.load(record_id)

    def test_records_limit(self):
        self.cfg.max_records = 2
        store = StateStore(self.cfg)
        store.create({})
        store.create({})
        self.assertCode("STATE_RECORD_LIMIT", lambda: store.create({}))

    def test_aggregate_state_limit_before_temporary_creation(self):
        store = StateStore(self.cfg)
        record_id = store.create({"x": "a" * 80})
        size = (self.state / (record_id + ".json")).stat().st_size
        with patch("seafile_coldstore.state.MAX_STATE_BYTES", size + 8):
            self.assertCode(
                "STATE_TOTAL_BYTES_LIMIT", lambda: store.create({"y": "b" * 20})
            )
            self.assertCode(
                "STATE_TOTAL_BYTES_LIMIT",
                lambda: store.reserve_budget("backup", uuid.uuid4().hex, 1),
            )
        self.assertEqual(store.usage()["record_count"], 1)
        self.assertFalse(list(self.state.glob(".tmp-*")))

    def test_records_stat_bound_before_bulk_read(self):
        store = StateStore(self.cfg)
        store.create({"x": "a" * 60})
        second = store.create({"x": "b" * 60})
        with patch("seafile_coldstore.state.MAX_STATE_BYTES", 100):
            with patch.object(
                store, "_read", side_effect=AssertionError("must not read bodies")
            ):
                self.assertCode("STATE_TOTAL_BYTES_LIMIT", store.records)
        path = self.state / (second + ".json")
        with path.open("r+b") as handle:
            handle.truncate(MAX_RECORD_BYTES + 1)
        self.assertCode("STATE_RECORD_TOO_LARGE", store.records)

    def test_persistent_budget_idempotence_and_conflict(self):
        store = StateStore(self.cfg)
        operation_id = uuid.uuid4().hex
        first = store.reserve_budget("backup", operation_id, 800)
        self.assertFalse(first["already_reserved"])
        again = StateStore(self.cfg).reserve_budget("backup", operation_id, 800)
        self.assertTrue(again["already_reserved"])
        self.assertEqual(again["used_bytes"], 800)
        self.assertCode(
            "BUDGET_RESERVATION_CONFLICT",
            lambda: store.reserve_budget("backup", operation_id, 700),
        )
        self.assertCode(
            "BYTE_BUDGET_EXCEEDED",
            lambda: store.reserve_budget("backup", uuid.uuid4().hex, 225),
        )
        store.reserve_budget("restore", uuid.uuid4().hex, 500)
        self.assertEqual(store.usage()["backup_reserved_bytes"], 800)
        self.assertEqual(store.usage()["restore_reserved_bytes"], 500)

    def test_budget_records_limit_including_zero_byte_reservations(self):
        self.cfg.max_records = 2
        store = StateStore(self.cfg)
        store.reserve_budget("backup", uuid.uuid4().hex, 0)
        store.reserve_budget("restore", uuid.uuid4().hex, 0)
        self.assertCode(
            "STATE_BUDGET_RECORD_LIMIT",
            lambda: store.reserve_budget("backup", uuid.uuid4().hex, 0),
        )

    def test_budget_input_validation(self):
        store = StateStore(self.cfg)
        for size in [True, -1, 1025, "1"]:
            self.assertCode(
                "INVALID_BUDGET_RESERVATION",
                lambda: store.reserve_budget("backup", uuid.uuid4().hex, size),
            )
        self.assertEqual(store.usage()["reservation_count"], 0)

    def test_failed_atomic_update_preserves_existing_record(self):
        store = StateStore(self.cfg)
        record_id = store.create({"x": 1})
        with patch(
            "seafile_coldstore.state.os.replace", side_effect=OSError("synthetic")
        ):
            self.assertCode(
                "STATE_COMMIT_UNCONFIRMED", lambda: store.update(record_id, {"x": 2})
            )
        self.assertEqual(store.load(record_id), {"x": 1})
        self.assertFalse(list(self.state.glob(".tmp-*")))

    def test_transaction_other_thread_busy(self):
        store = StateStore(self.cfg)
        result = []

        def attempt():
            try:
                store.create({})
            except SafeError as error:
                result.append(error.code)

        with store.transaction():
            thread = threading.Thread(target=attempt)
            thread.start()
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(result, ["STATE_BUSY"])

    def test_cross_process_transaction_lock_and_operation_independence(self):
        store = StateStore(self.cfg)
        code = """import pathlib,sys\nfrom types import SimpleNamespace\nfrom seafile_coldstore.state import StateStore\nfrom seafile_coldstore.errors import SafeError\ns=StateStore(SimpleNamespace(state_dir=pathlib.Path(sys.argv[1])))\ntry:\n with s.transaction(): print("ACQUIRED")\nexcept SafeError as e: print(e.code)\n"""
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        with store.transaction():
            child = subprocess.run(
                [sys.executable, "-B", "-c", code, str(self.state)],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(child.stdout.strip(), "STATE_BUSY")
        with store.operation():
            child = subprocess.run(
                [sys.executable, "-B", "-c", code, str(self.state)],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(child.stdout.strip(), "ACQUIRED")
        child = subprocess.run(
            [sys.executable, "-B", "-c", code, str(self.state)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(child.stdout.strip(), "ACQUIRED")

    def test_cross_process_operation_exclusion_and_crash_release(self):
        store = StateStore(self.cfg)
        code = """import pathlib,sys,os\nfrom types import SimpleNamespace\nfrom seafile_coldstore.state import StateStore\nfrom seafile_coldstore.errors import SafeError\ns=StateStore(SimpleNamespace(state_dir=pathlib.Path(sys.argv[1])))\ntry:\n with s.operation():\n  if sys.argv[2]=="crash": os._exit(0)\n  print("ACQUIRED")\nexcept SafeError as e: print(e.code)\n"""
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")

        def child(mode):
            return subprocess.run(
                [sys.executable, "-B", "-c", code, str(self.state), mode],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )

        with store.operation():
            self.assertEqual(child("normal").stdout.strip(), "STATE_BUSY")
        self.assertEqual(child("crash").returncode, 0)
        self.assertEqual(child("normal").stdout.strip(), "ACQUIRED")
        self.assertTrue((self.state / ".operation.lock").is_file())


if __name__ == "__main__":
    unittest.main()
