"""No real credentials/data: Windows stat-view contracts and temporary files."""

import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from seafile_coldstore import statview
from seafile_coldstore.config import load_config
from seafile_coldstore.errors import SafeError
from seafile_coldstore.paths import check_source, open_source, stat_source


def snapshot(ctime, **changes):
    fields = dict(
        st_dev=1,
        st_ino=2,
        st_size=8,
        st_mtime_ns=150,
        st_ctime_ns=ctime,
        st_birthtime_ns=100,
        st_mode=0o100600,
        st_nlink=1,
        st_file_attributes=0,
    )
    fields.update(changes)
    return SimpleNamespace(**fields)


class StatViewContracts(unittest.TestCase):
    def assertChanged(self, path_before, path_after, fd_before, fd_after):
        with (
            patch.object(statview, "WINDOWS", True),
            patch.object(statview.os, "lstat", side_effect=[path_before, path_after]),
            patch.object(statview.os, "fstat", side_effect=[fd_before, fd_after]),
            self.assertRaises(SafeError),
        ):
            statview.checked_fd_stat("synthetic", 42)

    def test_windows_cross_view_birthtime_is_distinct_from_change_time(self):
        with patch.object(statview, "WINDOWS", True):
            self.assertTrue(statview.same_file_views(snapshot(100), snapshot(200)))
            self.assertFalse(
                statview.same_file_views(
                    snapshot(100), snapshot(200, st_birthtime_ns=99)
                )
            )
            self.assertFalse(statview.same_view(snapshot(200), snapshot(201)))

    def test_checked_snapshot_returns_real_fd_change_time(self):
        path = snapshot(100)
        handle = snapshot(200)
        with (
            patch.object(statview, "WINDOWS", True),
            patch.object(statview.os, "lstat", side_effect=[path, path]),
            patch.object(statview.os, "fstat", side_effect=[handle, handle]),
        ):
            self.assertEqual(statview.checked_fd_stat("synthetic", 42).st_ctime_ns, 200)

    def test_fd_change_time_change_is_rejected_even_if_mtime_is_unchanged(self):
        self.assertChanged(snapshot(100), snapshot(100), snapshot(200), snapshot(201))

    def test_path_view_change_is_independently_rejected(self):
        self.assertChanged(snapshot(100), snapshot(101), snapshot(200), snapshot(200))

    def test_identity_link_count_and_alias_changes_are_rejected(self):
        for changed in (
            snapshot(200, st_ino=3),
            snapshot(200, st_nlink=2),
            snapshot(200, st_file_attributes=0x400),
        ):
            with self.subTest(change=changed):
                self.assertChanged(snapshot(100), snapshot(100), snapshot(200), changed)

    def test_posix_still_compares_ctime_across_views(self):
        with patch.object(statview, "WINDOWS", False):
            self.assertFalse(statview.same_file_views(snapshot(100), snapshot(200)))

    def test_own_write_close_only_exempts_windows_ctime(self):
        with patch.object(statview, "WINDOWS", True):
            self.assertTrue(
                statview.own_write_close_matches(snapshot(200), snapshot(201))
            )
            for change in (
                {"st_size": 9},
                {"st_ino": 3},
                {"st_mtime_ns": 151},
                {"st_nlink": 2},
                {"st_birthtime_ns": 101},
            ):
                self.assertFalse(
                    statview.own_write_close_matches(
                        snapshot(200), snapshot(201, **change)
                    )
                )
        with patch.object(statview, "WINDOWS", False):
            self.assertFalse(
                statview.own_write_close_matches(snapshot(200), snapshot(201))
            )

    def test_legacy_windows_creation_ctime_is_not_exempt_at_own_close(self):
        before, after = snapshot(100), snapshot(101)
        del before.st_birthtime_ns
        del after.st_birthtime_ns
        with patch.object(statview, "WINDOWS", True):
            self.assertFalse(statview.own_write_close_matches(before, after))
            after.st_ctime_ns = 100
            self.assertTrue(statview.own_write_close_matches(before, after))


class ActualStatViews(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="coldstore-statview-")
        self.base = Path(self.temp.name).resolve()
        self.source = self.base / "checkpoint.bin"
        self.source.write_bytes(b"original")
        self.root = SimpleNamespace(kind="local", path=self.base, read=True, write=True)
        self.cfg = SimpleNamespace(
            roots={"input": self.root},
            protected_paths=(),
            state_dir=self.base / "state",
            config_path=self.base / "policy.json",
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_normal_source_written_after_creation_has_stable_handle_metadata(self):
        time.sleep(0.02)
        self.source.write_bytes(b"rewritten")
        expected = stat_source(self.source)
        with open_source(self.cfg, "input", "checkpoint.bin") as handle:
            self.assertEqual(
                expected["ctime_ns"], os.fstat(handle.fileno()).st_ctime_ns
            )
            self.assertEqual(handle.read(), b"rewritten")
        check_source(self.source, expected)

    def test_config_written_after_creation_still_loads(self):
        config = self.base / "policy.json"
        config.write_bytes(b"{}")
        time.sleep(0.02)
        config.write_text(
            json.dumps(
                dict(
                    origin="https://storage.example",
                    repo_id="11111111-1111-4111-8111-111111111111",
                    cloud_prefix="/archives",
                    state_dir=str(self.base / "state"),
                    roots={"input": dict(kind="local", path=str(self.base), read=True)},
                )
            ),
            encoding="utf-8",
        )
        self.assertEqual(load_config(config).cloud_prefix, "/archives")

    def test_plan_fingerprint_rejects_later_same_size_write_with_restored_mtime(self):
        expected = stat_source(self.source)
        old_stat = self.source.stat()
        with open_source(self.cfg, "input", "checkpoint.bin") as handle:
            fd_before = os.fstat(handle.fileno())
            time.sleep(0.02)
            self.source.write_bytes(b"modified")
            os.utime(self.source, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns))
            fd_after = os.fstat(handle.fileno())
            if fd_after.st_ctime_ns == fd_before.st_ctime_ns:
                self.skipTest(
                    "Runtime/filesystem lacks independently changing handle ChangeTime"
                )
            self.assertFalse(statview.same_view(fd_before, fd_after))
            with self.assertRaises(SafeError):
                check_source(self.source, expected)


if __name__ == "__main__":
    unittest.main()
