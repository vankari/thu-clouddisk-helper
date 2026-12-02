"""Private, bounded state and crash-released cross-process advisory locks.

The operator owns the state directory and must keep it private. POSIX modes
are enforced. Windows operators must use a private user-profile directory/ACL;
same-authority local attackers are outside this module's security guarantee.
"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import re
import stat
import threading
import uuid

from .errors import SafeError
from .paths import _ancestors

MAX_RECORD_BYTES = 256 * 1024
MAX_STATE_BYTES = 16 * 1024 * 1024
_ID = re.compile(r"[0-9a-f]{32}\Z")


def _id(value):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise SafeError("INVALID_STATE_ID")
    return value


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise SafeError("STATE_DUPLICATE_KEY")
        out[key] = value
    return out


def _serialize(record):
    if not isinstance(record, dict):
        raise SafeError("STATE_RECORD_MUST_BE_OBJECT")

    def keys(value):
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                raise SafeError("STATE_INVALID_RECORD")
            for item in value.values():
                keys(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                keys(item)

    try:
        keys(record)
        raw = json.dumps(
            record, ensure_ascii=True, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise SafeError("STATE_INVALID_RECORD") from None
    if len(raw) > MAX_RECORD_BYTES:
        raise SafeError("STATE_RECORD_TOO_LARGE")
    return raw


class _PrivateLock:
    def __init__(self, store, name):
        self.store, self.name = store, name
        self.gate = threading.RLock()
        self.depth = 0

    @contextlib.contextmanager
    def hold(self):
        if not self.gate.acquire(blocking=False):
            raise SafeError("STATE_BUSY")
        fd = None
        acquired = False
        try:
            if self.depth:
                self.depth += 1
                try:
                    yield self.store
                finally:
                    self.depth -= 1
                return
            fd = self.store._open(self.name, os.O_RDWR | os.O_CREAT)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
                os.fsync(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except OSError:
                raise SafeError("STATE_BUSY") from None
            self.depth = 1
            try:
                yield self.store
            finally:
                self.depth = 0
        finally:
            if fd is not None:
                try:
                    if acquired:
                        if os.name == "nt":
                            import msvcrt

                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl

                            fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
                    self.gate.release()
            else:
                self.gate.release()


class StateStore:
    def __init__(self, cfg):
        self.cfg = cfg
        self.path = Path(cfg.state_dir)
        if not self.path.is_absolute() or self.path == Path(self.path.anchor):
            raise SafeError("UNSAFE_STATE_DIRECTORY")
        _ancestors(self.path.parent, directory=True)
        try:
            self.path.mkdir(mode=0o700)
        except FileExistsError:
            pass
        except OSError:
            raise SafeError("STATE_DIRECTORY_UNAVAILABLE") from None
        _ancestors(self.path, directory=True)
        self.identity = self._directory_identity()
        self._transactions = _PrivateLock(self, ".lock")
        self._operations = _PrivateLock(self, ".operation.lock")

    def _directory_identity(self):
        try:
            s = self.path.lstat()
        except OSError:
            raise SafeError("STATE_DIRECTORY_UNAVAILABLE") from None
        if (
            not stat.S_ISDIR(s.st_mode)
            or stat.S_ISLNK(s.st_mode)
            or getattr(s, "st_file_attributes", 0) & 0x400
        ):
            raise SafeError("UNSAFE_STATE_DIRECTORY")
        if os.name != "nt" and (
            s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) & 0o077
        ):
            raise SafeError("STATE_NOT_PRIVATE")
        return s.st_dev, s.st_ino

    def _check(self):
        _ancestors(self.path, directory=True)
        if self._directory_identity() != self.identity:
            raise SafeError("STATE_DIRECTORY_CHANGED")

    def _check_file(self, s):
        if (
            not stat.S_ISREG(s.st_mode)
            or s.st_nlink != 1
            or getattr(s, "st_file_attributes", 0) & 0x400
        ):
            raise SafeError("UNSAFE_STATE_FILE")
        if os.name != "nt" and (
            s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) & 0o077
        ):
            raise SafeError("STATE_NOT_PRIVATE")

    def _open(self, name, flags):
        self._check()
        if (
            not isinstance(name, str)
            or name != os.path.basename(name)
            or "/" in name
            or "\\" in name
        ):
            raise SafeError("INVALID_STATE_NAME")
        fd = None
        directory = None
        try:
            flags |= (
                getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            if os.name != "nt" and os.open in os.supports_dir_fd:
                directory = os.open(
                    self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                )
                if (
                    os.fstat(directory).st_dev,
                    os.fstat(directory).st_ino,
                ) != self.identity:
                    raise SafeError("STATE_DIRECTORY_CHANGED")
                fd = os.open(name, flags, 0o600, dir_fd=directory)
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            else:
                fd = os.open(self.path / name, flags, 0o600)
                current = (self.path / name).lstat()
            self._check_file(current)
            opened = os.fstat(fd)
            self._check_file(opened)
            if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
                raise SafeError("STATE_FILE_CHANGED")
            self._check()
            out, fd = fd, None
            return out
        except FileNotFoundError:
            raise SafeError("STATE_NOT_FOUND") from None
        except OSError:
            raise SafeError("STATE_IO_FAILED") from None
        finally:
            if fd is not None:
                os.close(fd)
            if directory is not None:
                os.close(directory)

    def _exists(self, name):
        self._check()
        try:
            s = (self.path / name).lstat()
        except FileNotFoundError:
            return False
        except OSError:
            raise SafeError("STATE_IO_FAILED") from None
        self._check_file(s)
        return True

    def transaction(self):
        return self._transactions.hold()

    def operation(self):
        return self._operations.hold()

    def _read(self, name):
        fd = self._open(name, os.O_RDONLY)
        try:
            with os.fdopen(fd, "rb") as handle:
                if os.fstat(handle.fileno()).st_size > MAX_RECORD_BYTES:
                    raise SafeError("STATE_RECORD_TOO_LARGE")
                raw = handle.read(MAX_RECORD_BYTES + 1)
            if len(raw) > MAX_RECORD_BYTES:
                raise SafeError("STATE_RECORD_TOO_LARGE")
            value = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_pairs,
                parse_constant=lambda value: (_ for _ in ()).throw(
                    SafeError("STATE_INVALID_JSON")
                ),
            )
            if not isinstance(value, dict):
                raise SafeError("STATE_RECORD_MUST_BE_OBJECT")
            return value
        except (ValueError, UnicodeError, RecursionError):
            raise SafeError("STATE_INVALID_JSON") from None
        except OSError:
            raise SafeError("STATE_IO_FAILED") from None

    def _sync_directory(self):
        self._check()
        if os.name == "nt":
            return
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _write(self, name, record, *, replace):
        raw = _serialize(record)  # Pure validation before any temporary file.
        self._check()
        sizes = self._sizes()
        if sum(sizes.values()) - sizes.get(name, 0) + len(raw) > MAX_STATE_BYTES:
            raise SafeError("STATE_TOTAL_BYTES_LIMIT")
        exists = self._exists(name)
        if replace and not exists:
            raise SafeError("STATE_NOT_FOUND")
        if not replace and exists:
            raise SafeError("STATE_ALREADY_EXISTS")
        temp = ".tmp-" + uuid.uuid4().hex
        fd = self._open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        temp_identity = None
        try:
            with os.fdopen(fd, "wb", buffering=0) as handle:
                s = os.fstat(handle.fileno())
                temp_identity = (s.st_dev, s.st_ino)
                view = memoryview(raw)
                while view:
                    n = handle.write(view)
                    if not n:
                        raise SafeError("STATE_IO_FAILED")
                    view = view[n:]
                handle.flush()
                os.fsync(handle.fileno())
            self._check()
            if replace:
                self._exists(name)  # Refuse a changed link or insecure mode.
                os.replace(self.path / temp, self.path / name)
            else:
                os.link(self.path / temp, self.path / name, follow_symlinks=False)
                os.unlink(self.path / temp)
            self._sync_directory()
        except OSError:
            raise SafeError("STATE_COMMIT_UNCONFIRMED") from None
        finally:
            # Only our still-identical private temporary inode may be removed.
            try:
                s = (self.path / temp).lstat()
                if (
                    (s.st_dev, s.st_ino) == temp_identity
                    and s.st_nlink == 1
                    and stat.S_ISREG(s.st_mode)
                ):
                    os.unlink(self.path / temp)
            except FileNotFoundError:
                pass

    def _ids(self):
        self._check()
        try:
            names = os.listdir(self.path)
        except OSError:
            raise SafeError("STATE_IO_FAILED") from None
        ids = []
        for name in names:
            if name.endswith(".json") and _ID.fullmatch(name[:-5]):
                self._exists(name)
                ids.append(name[:-5])
        return sorted(ids)

    def _sizes(self):
        """Bound aggregate state with stat calls before any bulk JSON read."""
        self._check()
        try:
            names = os.listdir(self.path)
            sizes = {}
            total = 0
            for name in names:
                if name != "_budget.json" and not (
                    name.endswith(".json") and _ID.fullmatch(name[:-5])
                ):
                    continue
                s = (self.path / name).lstat()
                self._check_file(s)
                if s.st_size > MAX_RECORD_BYTES:
                    raise SafeError("STATE_RECORD_TOO_LARGE")
                total += s.st_size
                if total > MAX_STATE_BYTES:
                    raise SafeError("STATE_TOTAL_BYTES_LIMIT")
                sizes[name] = s.st_size
            return sizes
        except OSError:
            raise SafeError("STATE_IO_FAILED") from None

    def create(self, record):
        _serialize(record)
        with self.transaction():
            if len(self._ids()) >= self.cfg.max_records:
                raise SafeError("STATE_RECORD_LIMIT")
            record_id = uuid.uuid4().hex
            self._write(record_id + ".json", record, replace=False)
            return record_id

    def load(self, record_id):
        name = _id(record_id) + ".json"
        with self.transaction():
            return self._read(name)

    def update(self, record_id, record):
        name = _id(record_id) + ".json"
        _serialize(record)
        with self.transaction():
            self._write(name, record, replace=True)

    def records(self):
        """Internal records with a trusted id field; never return raw tool state."""
        with self.transaction():
            self._sizes()
            return [
                dict(self._read(record_id + ".json"), id=record_id)
                for record_id in self._ids()
            ]

    def _ledger(self):
        if not self._exists("_budget.json"):
            return dict(version=1, backup={}, restore={})
        ledger = self._read("_budget.json")
        if set(ledger) != {"version", "backup", "restore"} or ledger["version"] != 1:
            raise SafeError("STATE_BAD_BUDGET_LEDGER")
        count = 0
        for kind in ("backup", "restore"):
            entries = ledger[kind]
            if not isinstance(entries, dict):
                raise SafeError("STATE_BAD_BUDGET_LEDGER")
            count += len(entries)
            for key, size in entries.items():
                _id(key)
                if type(size) is not int or size < 0:
                    raise SafeError("STATE_BAD_BUDGET_LEDGER")
        if count > self.cfg.max_records:
            raise SafeError("STATE_BUDGET_RECORD_LIMIT")
        return ledger

    def reserve_budget(self, kind, operation_id, size):
        if (
            kind not in ("backup", "restore")
            or type(size) is not int
            or not 0 <= size <= self.cfg.max_file_bytes
        ):
            raise SafeError("INVALID_BUDGET_RESERVATION")
        _id(operation_id)
        limit = (
            self.cfg.max_total_backup_bytes
            if kind == "backup"
            else self.cfg.max_total_restore_bytes
        )
        with self.transaction():
            ledger = self._ledger()
            entries = ledger[kind]
            total = sum(entries.values())
            if operation_id in entries:
                if entries[operation_id] != size:
                    raise SafeError("BUDGET_RESERVATION_CONFLICT")
                return dict(
                    kind=kind,
                    operation_id=operation_id,
                    reserved_bytes=size,
                    used_bytes=total,
                    limit_bytes=limit,
                    already_reserved=True,
                )
            if (
                sum(len(ledger[k]) for k in ("backup", "restore"))
                >= self.cfg.max_records
            ):
                raise SafeError("STATE_BUDGET_RECORD_LIMIT")
            if total + size > limit:
                raise SafeError("BYTE_BUDGET_EXCEEDED")
            entries[operation_id] = size
            self._write("_budget.json", ledger, replace=self._exists("_budget.json"))
            return dict(
                kind=kind,
                operation_id=operation_id,
                reserved_bytes=size,
                used_bytes=total + size,
                limit_bytes=limit,
                already_reserved=False,
            )

    def usage(self):
        with self.transaction():
            sizes = self._sizes()
            ledger = self._ledger()
            return dict(
                record_count=len(self._ids()),
                max_records=self.cfg.max_records,
                backup_reserved_bytes=sum(ledger["backup"].values()),
                restore_reserved_bytes=sum(ledger["restore"].values()),
                backup_budget_bytes=self.cfg.max_total_backup_bytes,
                restore_budget_bytes=self.cfg.max_total_restore_bytes,
                state_bytes=sum(sizes.values()),
                max_state_bytes=MAX_STATE_BYTES,
                reservation_count=sum(len(ledger[k]) for k in ("backup", "restore")),
            )
