"""Credential-free streaming restore and GET-to-SSH relay (standard library only).

One JSON job on stdin restores directly. --relay-stdout writes a bounded JSON
frame followed by file bytes; --receive-relay reads that protocol at the far
end. Short links stay in memory and never enter receipts or ownership files.
Final paths are never overwritten. No source deletion or checksum exists.
Allowed roots must be trusted directories; concurrent hostile directory moves
cannot be made fully race-proof with the cross-platform standard library.
"""

from __future__ import annotations

import json
import os
from pathlib import PurePosixPath
import re
import secrets
import stat
import time
import urllib.parse
import uuid
from .statview import WINDOWS, regular_stat, checked_fd_stat, own_write_close_matches

CHUNK = 1024 * 1024
MAX_INPUT = 2 * CHUNK
MAX_OWNER = 64 * 1024
PROTOCOL = "seafile-coldstore-restore-v1"
RELAY_COMMIT = b"\nSEAFILE-COLDSTORE-VALIDATED-EOF-v1\n"
SECRET_KEYS = {
    "password",
    "passwd",
    "cookie",
    "cookies",
    "authorization",
    "credentials",
    "username",
    "auth_token",
    "session_cookie",
}
FP_FIELDS = ("dev", "ino", "size", "mtime_ns", "ctime_ns", "mode", "nlink")


class RestoreFailure(Exception):
    def __init__(self, code, message, **evidence):
        super().__init__(message)
        self.code, self.message, self.evidence = code, message, evidence


def fingerprint(s):
    return dict(
        dev=s.st_dev,
        ino=s.st_ino,
        size=s.st_size,
        mtime_ns=s.st_mtime_ns,
        ctime_ns=s.st_ctime_ns,
        mode=s.st_mode,
        nlink=s.st_nlink,
    )


def reject_credentials(value):
    if isinstance(value, dict):
        for k, v in value.items():
            if str(k).lower() in SECRET_KEYS:
                raise RestoreFailure(
                    "INVALID_JOB",
                    "Only temporary links are accepted; account credentials are forbidden.",
                )
            reject_credentials(v)
    elif isinstance(value, list):
        for item in value:
            reject_credentials(item)


from .network import Origin


def cloud_identity(job):
    try:
        c = job["cloud"]
        repo = str(uuid.UUID(str(c["repo_id"])))
        path, fid = str(c["file_path"]), str(c["server_file_id"])
        size = int(job["expected_size"])
        if (
            not path.startswith("/")
            or path.endswith("/")
            or ".." in PurePosixPath(path).parts
            or "\\" in path
            or any(ord(ch) < 32 for ch in path)
        ):
            raise ValueError()
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", fid) or size < 0:
            raise ValueError()
        if (
            job.get("controller_version_confirmed") is not True
            or int(job.get("committed_size", -1)) != size
        ):
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise RestoreFailure(
            "INVALID_JOB",
            "Restore requires an exact controller-confirmed file ID and committed size.",
        ) from None
    return dict(repo_id=repo, file_path=path, server_file_id=fid), size


def _regular(s):
    return (
        stat.S_ISREG(s.st_mode)
        and not stat.S_ISLNK(s.st_mode)
        and not (getattr(s, "st_file_attributes", 0) & 0x400)
    )


def _key(path):
    return os.path.normcase(os.path.normpath(path))


class DirectoryGuard:
    def __init__(self, destination):
        try:
            raw_path, raw_root = (
                os.fspath(destination["path"]),
                os.fspath(destination["allowed_root"]),
            )
            if not os.path.isabs(raw_path) or not os.path.isabs(raw_root):
                raise ValueError()
            self.path, self.root = os.path.abspath(raw_path), os.path.abspath(raw_root)
            self.parent, self.leaf = (
                os.path.dirname(self.path),
                os.path.basename(self.path),
            )
            if not self.leaf or ":" in self.leaf or any(ord(c) < 32 for c in self.leaf):
                raise ValueError()
            if (
                os.path.commonpath([self.path, self.root]) != self.root
                or self.path == self.root
            ):
                raise ValueError()
        except (KeyError, TypeError, ValueError):
            raise RestoreFailure(
                "INVALID_DESTINATION",
                "Destination must be below its explicit absolute allowed root.",
            ) from None
        self.parent_ids = {}
        p = self.parent
        while True:
            s = os.lstat(p)
            if (
                not stat.S_ISDIR(s.st_mode)
                or stat.S_ISLNK(s.st_mode)
                or getattr(s, "st_file_attributes", 0) & 0x400
            ):
                raise RestoreFailure(
                    "INVALID_DESTINATION",
                    "Directory aliases and reparse points are not followed.",
                )
            self.parent_ids[p] = (s.st_dev, s.st_ino)
            q = os.path.dirname(p)
            if q == p:
                break
            p = q
        if _key(os.path.realpath(self.path)) != _key(self.path) or _key(
            os.path.realpath(self.root)
        ) != _key(self.root):
            raise RestoreFailure(
                "INVALID_DESTINATION", "Destination resolves through an alias."
            )
        self.dirfd = None
        if os.name != "nt" and os.open in os.supports_dir_fd:
            self.dirfd = os.open(
                self.parent,
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
        self.check()

    def check(self):
        for p, old in self.parent_ids.items():
            s = os.lstat(p)
            if (
                (s.st_dev, s.st_ino) != old
                or not stat.S_ISDIR(s.st_mode)
                or stat.S_ISLNK(s.st_mode)
                or getattr(s, "st_file_attributes", 0) & 0x400
            ):
                raise RestoreFailure(
                    "DESTINATION_CHANGED", "Destination directory identity changed."
                )
        if self.dirfd is not None:
            s = os.fstat(self.dirfd)
            if (s.st_dev, s.st_ino) != self.parent_ids[self.parent]:
                raise RestoreFailure(
                    "DESTINATION_CHANGED", "Directory handle identity changed."
                )

    def full(self, leaf):
        if not leaf or os.path.basename(leaf) != leaf or "/" in leaf or "\\" in leaf:
            raise RestoreFailure("INVALID_PART", "Invalid owned partial filename.")
        return os.path.join(self.parent, leaf)

    def lstat(self, leaf):
        self.check()
        value = (
            os.stat(leaf, dir_fd=self.dirfd, follow_symlinks=False)
            if self.dirfd is not None
            else os.lstat(self.full(leaf))
        )
        # Persist real Windows handle ChangeTime, not path birthtime masquerading
        # as ctime. Link-count two is expected briefly during our own commit.
        if WINDOWS and _regular(value):
            return regular_stat(self.full(leaf), single_link=False)
        return value

    def exists(self, leaf):
        try:
            self.lstat(leaf)
            return True
        except FileNotFoundError:
            return False

    def open(self, leaf, flags):
        self.check()
        flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = (
            os.open(leaf, flags, 0o600, dir_fd=self.dirfd)
            if self.dirfd is not None
            else os.open(self.full(leaf), flags, 0o600)
        )
        try:
            s = checked_fd_stat(self.full(leaf), fd) if WINDOWS else os.fstat(fd)
            if (
                not _regular(s)
                or s.st_nlink != 1
                or fingerprint(s) != fingerprint(self.lstat(leaf))
            ):
                raise RestoreFailure(
                    "INVALID_PART",
                    "Owned file must be regular, single-link and stable.",
                )
        except Exception:
            os.close(fd)
            raise
        return fd

    def unlink(self, leaf):
        self.check()
        if self.dirfd is not None:
            os.unlink(leaf, dir_fd=self.dirfd)
        else:
            os.unlink(self.full(leaf))

    def replace(self, old, new):
        self.check()
        if self.dirfd is not None:
            os.replace(old, new, src_dir_fd=self.dirfd, dst_dir_fd=self.dirfd)
        else:
            os.replace(self.full(old), self.full(new))

    def link_final(self, part):
        self.check()
        if self.dirfd is not None:
            os.link(
                part,
                self.leaf,
                src_dir_fd=self.dirfd,
                dst_dir_fd=self.dirfd,
                follow_symlinks=False,
            )
        else:
            os.link(self.full(part), self.path, follow_symlinks=False)

    def sync(self):
        if self.dirfd is None:
            return "unavailable_in_windows_stdlib"
        os.fsync(self.dirfd)
        return "fsync_completed"

    def close(self):
        if self.dirfd is not None:
            os.close(self.dirfd)
            self.dirfd = None


class OwnedPart:
    def __init__(self, guard, identity, size, resume=None):
        self.g, self.identity, self.size = guard, identity, size
        self.handle = None
        self.linked = False
        if self.g.exists(self.g.leaf):
            raise RestoreFailure(
                "TARGET_EXISTS",
                "No existing final path is overwritten, including a prior interrupted commit.",
            )
        if resume:
            rid = resume.get("restore_id", "")
            if not re.fullmatch(r"[0-9a-f]{32}", rid):
                raise RestoreFailure(
                    "INVALID_PART", "Invalid partial ownership reference."
                )
            self.restore_id = rid
        else:
            self.restore_id = secrets.token_hex(16)
        self.part = "." + self.g.leaf + "." + self.restore_id + ".part"
        self.owner = self.part + ".owner.json"
        if resume:
            if resume.get("part_path") != self.g.full(self.part) or resume.get(
                "ownership_path"
            ) != self.g.full(self.owner):
                raise RestoreFailure(
                    "INVALID_PART", "Partial paths do not match the unique owned names."
                )
            owner_fd = self.g.open(self.owner, os.O_RDONLY)
            with os.fdopen(owner_fd, "rb") as h:
                raw = h.read(MAX_OWNER + 1)
                self.owner_fp = fingerprint(os.fstat(h.fileno()))
            if len(raw) > MAX_OWNER:
                raise RestoreFailure("INVALID_PART", "Ownership evidence is oversized.")
            try:
                state = json.loads(raw)
                required = dict(
                    protocol=PROTOCOL,
                    restore_id=self.restore_id,
                    destination=self.g.path,
                    allowed_root=self.g.root,
                    cloud=identity,
                    expected_size=size,
                )
                if any(state.get(k) != v for k, v in required.items()):
                    raise ValueError()
                if state.get("checkpoint_id") != resume.get(
                    "checkpoint_id"
                ) or state.get("part_fingerprint") != resume.get("part_fingerprint"):
                    raise ValueError()
                self.offset = int(state["durable_offset"])
                if (
                    not 0 <= self.offset <= size
                    or self.offset != state["part_fingerprint"]["size"]
                ):
                    raise ValueError()
            except (KeyError, TypeError, ValueError):
                raise RestoreFailure(
                    "INVALID_PART",
                    "Ownership evidence belongs to another object or checkpoint.",
                ) from None
            fd = self.g.open(self.part, os.O_RDWR)
            self.handle = os.fdopen(fd, "r+b", buffering=0)
            if fingerprint(os.fstat(fd)) != state["part_fingerprint"]:
                self.close()
                raise RestoreFailure(
                    "PART_CHANGED",
                    "Partial identity changed or contains an uncheckpointed tail; it was not modified.",
                )
            self.state = state
            self.etag = state.get("etag")
            self.handle.seek(self.offset)
        else:
            fd = self.g.open(self.part, os.O_RDWR | os.O_CREAT | os.O_EXCL)
            self.handle = os.fdopen(fd, "w+b", buffering=0)
            self.offset, self.etag, self.owner_fp = 0, None, None
            self.state = dict(
                protocol=PROTOCOL,
                restore_id=self.restore_id,
                destination=self.g.path,
                allowed_root=self.g.root,
                cloud=identity,
                expected_size=size,
            )
            try:
                self.checkpoint()
            except Exception:
                self.close()
                raise

    def check(self):
        self.g.check()
        if self.g.exists(self.g.leaf):
            raise RestoreFailure(
                "TARGET_EXISTS", "Final path appeared; no partial will be modified."
            )
        a, b = os.fstat(self.handle.fileno()), self.g.lstat(self.part)
        if not _regular(a) or a.st_nlink != 1 or fingerprint(a) != fingerprint(b):
            raise RestoreFailure(
                "PART_CHANGED", "Partial identity or link count changed."
            )
        if (
            self.owner_fp is not None
            and fingerprint(self.g.lstat(self.owner)) != self.owner_fp
        ):
            raise RestoreFailure("PART_CHANGED", "Ownership evidence changed.")

    def checkpoint(self):
        self.check()
        self.handle.flush()
        os.fsync(self.handle.fileno())
        self.state.update(
            checkpoint_id=secrets.token_hex(16),
            durable_offset=self.offset,
            part_fingerprint=fingerprint(os.fstat(self.handle.fileno())),
            etag=self.etag,
        )
        raw = json.dumps(self.state, ensure_ascii=True).encode()
        tmp = self.owner + ".tmp-" + secrets.token_hex(12)
        if self.owner_fp is None:
            leaf = self.owner
        else:
            leaf = tmp
        fd = self.g.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, "wb") as h:
            h.write(raw)
            h.flush()
            os.fsync(h.fileno())
        if self.owner_fp is not None:
            self.check()
            self.g.replace(tmp, self.owner)
        self.owner_fp = fingerprint(self.g.lstat(self.owner))
        self.directory_sync = self.g.sync()
        return self.resume()

    def resume(self):
        return dict(
            restore_id=self.restore_id,
            part_path=self.g.full(self.part),
            ownership_path=self.g.full(self.owner),
            checkpoint_id=self.state["checkpoint_id"],
            part_fingerprint=self.state["part_fingerprint"],
            durable_offset=self.state["durable_offset"],
            server_file_id=self.identity["server_file_id"],
            expected_size=self.size,
        )

    def restart(self):
        self.check()
        self.handle.seek(0)
        self.handle.truncate(0)
        self.offset = 0
        self.checkpoint()

    def write(self, data):
        self.check()
        view = memoryview(data)
        while view:
            n = self.handle.write(view)
            if not n:
                raise RestoreFailure(
                    "RESTORE_INTERRUPTED", "Partial-file write made no progress."
                )
            view = view[n:]
            self.offset += n
        self.check()

    def commit(self, hook=None):
        if self.offset != self.size:
            raise RestoreFailure(
                "SIZE_MISMATCH", "Partial has not reached the exact committed size."
            )
        self.checkpoint()
        if hook:
            hook("before_link", self)
        self.check()
        before_close = os.fstat(self.handle.fileno())
        self.close()
        after_close = self.g.lstat(self.part)
        if not own_write_close_matches(before_close, after_close):
            raise RestoreFailure(
                "PART_CHANGED", "Partial changed before no-clobber commit."
            )
        fp = fingerprint(after_close)
        try:
            self.g.link_final(self.part)
        except FileExistsError:
            raise RestoreFailure(
                "TARGET_EXISTS", "Final path appeared; no-clobber commit refused it."
            ) from None
        except OSError:
            raise RestoreFailure(
                "COMMIT_FAILED_KEEP_PART",
                "No-clobber hardlink commit is unavailable; no overwrite fallback was attempted.",
            ) from None
        self.linked = True
        if hook:
            hook("after_link", self)
        final = self.g.lstat(self.g.leaf)
        part = self.g.lstat(self.part)
        if (
            not _regular(final)
            or (final.st_dev, final.st_ino, final.st_size)
            != (fp["dev"], fp["ino"], self.size)
            or final.st_ino != part.st_ino
        ):
            raise RestoreFailure(
                "COMMIT_UNCONFIRMED",
                "Final path did not match the owned partial after link.",
            )
        self.directory_sync = self.g.sync()
        self.g.unlink(self.part)
        self.g.unlink(self.owner)
        self.directory_sync = self.g.sync()
        return fingerprint(self.g.lstat(self.g.leaf))

    def close(self):
        if self.handle is not None:
            self.handle.close()
            self.handle = None


class Download:
    def __init__(self, job, offset=0, previous_etag=None, test_loopback=False):
        self.conn = self.response = None
        self.cloud, self.size = cloud_identity(job)
        self.offset = offset
        origin = Origin.parse(job["allowed_origin"], test_loopback)
        url = str(job["link"])
        if Origin.parse(url, test_loopback) != origin:
            raise RestoreFailure(
                "UNSAFE_ENDPOINT", "Temporary link is outside the explicit origin."
            )
        timeout = float(job.get("timeout_seconds", 60))
        if not 1 <= timeout <= 300:
            raise RestoreFailure(
                "INVALID_JOB", "Timeout must be between 1 and 300 seconds."
            )
        p = urllib.parse.urlsplit(url)
        target = (p.path or "/") + ("?" + p.query if p.query else "")
        headers = {
            "Accept-Encoding": "identity",
            "Connection": "close",
            "User-Agent": "SeafileColdstore/0.1 (operator-authorized client)",
        }
        if offset:
            headers["Range"] = f"bytes={offset}-"
        self.conn = origin.connect(timeout)
        try:
            self.conn.request("GET", target, headers=headers)
            self.response = self.conn.getresponse()
            r = self.response
            if r.status in (401, 403) or 300 <= r.status < 400:
                raise RestoreFailure(
                    "LINK_EXPIRED",
                    "Authentication response or redirect refused; refresh the link locally.",
                    http_status=r.status,
                )
            ctype = (r.getheader("Content-Type") or "").lower()
            if "text/html" in ctype or "application/xhtml" in ctype:
                raise RestoreFailure(
                    "HTML_RESPONSE",
                    "HTML is not accepted as file data.",
                    http_status=r.status,
                )
            if r.status not in (200, 206):
                raise RestoreFailure(
                    "DOWNLOAD_REJECTED",
                    "Unexpected file response.",
                    http_status=r.status,
                )
            if (r.getheader("Content-Encoding") or "identity").lower() != "identity":
                raise RestoreFailure(
                    "BAD_RESPONSE",
                    "Encoded content cannot be restored as original bytes.",
                )

            def one(name):
                vals = r.headers.get_all(name) or []
                if len(vals) > 1:
                    raise RestoreFailure(
                        "BAD_RESPONSE", "Duplicate framing or version headers refused."
                    )
                return vals[0] if vals else None

            cl, cr, te, etag = (
                one("Content-Length"),
                one("Content-Range"),
                one("Transfer-Encoding"),
                one("ETag"),
            )
            if te is not None and (te.lower() != "chunked" or cl is not None):
                raise RestoreFailure(
                    "BAD_RESPONSE", "Ambiguous transfer framing refused."
                )
            self.etag = (
                etag
                if etag is not None
                and re.fullmatch(r'(?:W/)?"[A-Za-z0-9_.:-]{1,256}"', etag)
                else None
            )
            expected_etag = job.get("expected_etag") or previous_etag
            if expected_etag is not None and self.etag != expected_etag:
                raise RestoreFailure(
                    "OBJECT_VERSION_CHANGED", "The observed object ETag changed."
                )
            if r.status == 200:
                if cr is not None:
                    raise RestoreFailure(
                        "BAD_RANGE", "HTTP200 must not contain Content-Range."
                    )
                self.offset = 0
            else:
                m = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", cr or "")
                if (
                    not offset
                    or m is None
                    or tuple(map(int, m.groups())) != (offset, self.size - 1, self.size)
                ):
                    raise RestoreFailure(
                        "BAD_RANGE",
                        "HTTP206 range does not exactly match the owned checkpoint.",
                    )
            remaining = self.size - self.offset
            if cl is not None and (
                not re.fullmatch(r"\d+", cl) or int(cl) != remaining
            ):
                raise RestoreFailure(
                    "SIZE_MISMATCH",
                    "Response length does not match the fixed committed size.",
                )
            self.first = r.read(min(CHUNK, remaining)) if remaining else b""
            sample = self.first[:1024].lstrip(b"\xef\xbb\xbf \r\n\t").lower()
            if re.match(rb"<(?:!doctype\s+html|html\b|head\b|body\b)", sample):
                raise RestoreFailure(
                    "HTML_RESPONSE",
                    "Login HTML was detected before writing any file bytes.",
                )
        except Exception:
            self.close()
            raise

    def chunks(self):
        remaining = self.size - self.offset
        first = self.first
        while remaining:
            data = (
                first
                if first is not None
                else self.response.read(min(CHUNK, remaining))
            )
            first = None
            if not data:
                raise RestoreFailure(
                    "RESTORE_INTERRUPTED", "Response ended before its committed size."
                )
            if len(data) > remaining:
                raise RestoreFailure(
                    "LONG_READ", "Response exceeds its committed size."
                )
            yield data
            remaining -= len(data)
        if self.response.read(1):
            raise RestoreFailure("LONG_READ", "Response exceeds its committed size.")

    def close(self):
        if self.response is not None:
            self.response.close()
        if self.conn is not None:
            self.conn.close()


def _base_receipt(action):
    return dict(
        schema_version=1,
        action=action,
        hash_operations=0,
        source_delete_operations=0,
        started_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        events=[],
    )


def _failure(receipt, exc):
    if isinstance(exc, RestoreFailure):
        receipt.update(status=exc.code, message=exc.message, **exc.evidence)
    else:
        receipt.update(
            status="RESTORE_INTERRUPTED",
            message="Restore stopped; no existing final file was overwritten.",
            exception_type=type(exc).__name__,
        )
    return receipt


def run_job(job, *, _test_loopback=False, _test_hook=None, input_stream=None):
    """Restore from HTTPS, or receive a previously validated full relay stream.

    A renewed link can be used with the returned resume checkpoint. The local
    controller must freshly confirm the same file ID and size. Uncheckpointed
    hard-kill tails are refused rather than silently trusted or discarded.
    """
    receipt = _base_receipt(job.get("action"))
    guard = part = download = None
    try:
        reject_credentials(job)
        if job.get("action") not in ("restore", "receive_relay"):
            raise RestoreFailure(
                "INVALID_JOB", "Only restore and receive_relay actions are accepted."
            )
        cloud, size = cloud_identity(job)
        receipt.update(cloud=cloud, expected_size=size)
        guard = DirectoryGuard(job["destination"])
        part = OwnedPart(guard, cloud, size, job.get("resume"))
        receipt.update(
            destination=guard.path, resume=part.resume(), bytes_written_this_attempt=0
        )
        if job["action"] == "restore":
            offset = part.offset
            if offset == size and offset:
                offset = 0
                receipt["events"].append(dict(reason="EOF_PART_RECHECK_FROM_ZERO"))
            download = Download(job, offset, part.etag, _test_loopback)
            if download.offset == 0 and part.offset:
                receipt["events"].append(
                    dict(
                        reason="FULL_RESPONSE_RESTARTED_PART_FROM_ZERO",
                        discarded_offset=part.offset,
                    )
                )
                part.restart()
            part.etag = download.etag
            chunks = download.chunks()
        else:
            if job.get("resume") or input_stream is None:
                raise RestoreFailure(
                    "INVALID_JOB",
                    "Relay reception starts a fresh owned partial and requires a binary stream.",
                )

            def stream_chunks():
                left = size
                while left:
                    b = input_stream.read(min(CHUNK, left))
                    if not b:
                        raise RestoreFailure(
                            "RESTORE_INTERRUPTED",
                            "Relay ended before its expected size.",
                        )
                    if len(b) > left:
                        raise RestoreFailure(
                            "LONG_READ", "Relay exceeds its declared size."
                        )
                    yield b
                    left -= len(b)
                # A sender can discover malformed HTTP framing only after
                # forwarding all expected bytes. EOF alone must not commit.
                trailer = bytearray()
                while len(trailer) <= len(RELAY_COMMIT):
                    b = input_stream.read(len(RELAY_COMMIT) + 1 - len(trailer))
                    if not b:
                        break
                    trailer.extend(b)
                if bytes(trailer) != RELAY_COMMIT:
                    raise RestoreFailure(
                        "RELAY_NOT_COMMITTED",
                        "Validated-EOF commit marker is absent or invalid; retain the partial.",
                    )

            chunks = stream_chunks()
        for data in chunks:
            part.write(data)
            receipt["bytes_written_this_attempt"] += len(data)
        final_fp = part.commit(_test_hook)
        receipt.pop("resume", None)
        receipt.update(
            status="RESTORED_NO_CLOBBER_NEEDS_CONTROLLER_CONFIRMATION",
            final_fingerprint=final_fp,
            restored_size=size,
            parent_directory_sync=part.directory_sync,
            next_step="LOCAL_RECHECK_SAME_CLOUD_OBJECT_ID_AND_SIZE; NEVER_REMOVE_A_SOURCE_HERE",
        )
    except Exception as exc:
        _failure(receipt, exc)
        if part is not None and part.handle is not None and not part.linked:
            try:
                receipt["resume"] = part.checkpoint()
            except Exception:
                receipt["partial_checkpoint_usable"] = False
        if part is not None and part.linked:
            receipt.update(
                status="COMMIT_UNCONFIRMED_FINAL_RETAINED",
                final_path_may_exist=True,
                message="An interrupted no-clobber commit may have created the final link; never resume writing this partial.",
            )
    finally:
        if download is not None:
            download.close()
        if part is not None:
            part.close()
        if guard is not None:
            guard.close()
    receipt["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return receipt


def _write_all(sink, data):
    view = memoryview(data)
    while view:
        n = sink.write(view)
        if n is None:
            raise RestoreFailure(
                "RELAY_INTERRUPTED", "Relay sink did not report a bounded write count."
            )
        if not isinstance(n, int) or not 0 < n <= len(view):
            raise RestoreFailure(
                "RELAY_INTERRUPTED", "Relay sink made invalid or zero write progress."
            )
        view = view[n:]


def relay_download(job, sink, *, framed=False, _test_loopback=False):
    """GET into a binary sink such as Popen(...).stdin with <=1MiB blocks.

    framed=True prepends the exact receive_relay JSON line accepted by this
    module's --receive-relay CLI. Close SSH stdin after return, then require
    the receiver's independent success receipt and process exit. This function
    never retries a non-rewindable sink and never claims a remote commit.
    """
    result = _base_receipt("relay_download")
    download = None
    try:
        reject_credentials(job)
        if job.get("resume"):
            raise RestoreFailure(
                "INVALID_JOB",
                "A relay retry needs a fresh receiver; automatic append/restart is forbidden.",
            )
        cloud, size = cloud_identity(job)
        result.update(
            cloud=cloud, expected_size=size, bytes_relayed=0, max_write_request=0
        )
        download = Download(job, test_loopback=_test_loopback)
        if framed:
            # Do not forward link, origin, account credentials, arbitrary fields,
            # or local HTTP response headers to the SSH receiver.
            frame_job = dict(
                action="receive_relay",
                cloud=cloud,
                expected_size=size,
                committed_size=size,
                controller_version_confirmed=True,
                destination=job["destination"],
            )
            frame = (
                json.dumps(
                    dict(protocol=PROTOCOL, job=frame_job), ensure_ascii=True
                ).encode()
                + b"\n"
            )
            if len(frame) > MAX_OWNER:
                raise RestoreFailure("INVALID_JOB", "Relay header is oversized.")
            _write_all(sink, frame)
        for data in download.chunks():
            _write_all(sink, data)
            result["bytes_relayed"] += len(data)
            result["max_write_request"] = max(result["max_write_request"], len(data))
        if framed:
            # This marker is deliberately withheld on every HTTP failure,
            # including an extra-byte error after the expected payload.
            _write_all(sink, RELAY_COMMIT)
        if hasattr(sink, "flush"):
            sink.flush()
        result.update(
            status="RELAY_SENT_NEEDS_RECEIVER_RECEIPT",
            automatic_retries=0,
            next_step="CLOSE_STDIN_THEN_REQUIRE_RECEIVER_COMMIT_RECEIPT_AND_FINAL_OBJECT_PROBE",
        )
    except Exception as exc:
        _failure(result, exc)
        result.update(sink_may_contain_prefix=True, automatic_retries=0)
    finally:
        if download is not None:
            download.close()
    result["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return result


def receive_relay(stream):
    try:
        raw = stream.readline(MAX_OWNER + 1)
        if not raw.endswith(b"\n") or len(raw) > MAX_OWNER:
            raise ValueError()
        frame = json.loads(raw)
        if (
            frame.get("protocol") != PROTOCOL
            or frame["job"].get("action") != "receive_relay"
        ):
            raise ValueError()
        return run_job(frame["job"], input_stream=stream)
    except Exception:
        return dict(
            status="INVALID_RELAY_FRAME",
            message="Supply one bounded restore frame and its exact binary payload.",
            hash_operations=0,
            source_delete_operations=0,
        )
