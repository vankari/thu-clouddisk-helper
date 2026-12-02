"""Compare like stat views; retain real Windows handle ChangeTime evidence.

Windows CPython 3.12+ path stat reports birthtime in st_ctime while fstat
reports ChangeTime. Never compare these unlike fields or erase ChangeTime.
Cross-view checks bind identity/size/mode/mtime/links and birthtime; each view
also has its own complete before/after ctime stability check.
"""

from __future__ import annotations

import os
import stat

from .errors import SafeError

WINDOWS = os.name == "nt"
FIELDS = (
    "st_dev",
    "st_ino",
    "st_size",
    "st_mtime_ns",
    "st_ctime_ns",
    "st_mode",
    "st_nlink",
)


def same_view(before, after):
    return all(getattr(before, key) == getattr(after, key) for key in FIELDS) and (
        getattr(before, "st_birthtime_ns", None)
        == getattr(after, "st_birthtime_ns", None)
    )


def same_file_views(path_stat, handle_stat):
    keys = FIELDS if not WINDOWS else tuple(k for k in FIELDS if k != "st_ctime_ns")
    if not all(getattr(path_stat, key) == getattr(handle_stat, key) for key in keys):
        return False
    if WINDOWS:
        path_birth = getattr(path_stat, "st_birthtime_ns", path_stat.st_ctime_ns)
        handle_birth = getattr(handle_stat, "st_birthtime_ns", handle_stat.st_ctime_ns)
        return path_birth == handle_birth
    return True


def _regular(value, single_link):
    return (
        stat.S_ISREG(value.st_mode)
        and not stat.S_ISLNK(value.st_mode)
        and not (getattr(value, "st_file_attributes", 0) & 0x400)
        and (not single_link or value.st_nlink == 1)
    )


def checked_fd_stat(path, fd, *, path_before=None, single_link=True):
    """Bind an already-open regular fd to a stable no-follow path snapshot."""
    before = os.lstat(path) if path_before is None else path_before
    opened = os.fstat(fd)
    after_path = os.lstat(path)
    after_fd = os.fstat(fd)
    if (
        not all(
            _regular(s, single_link) for s in (before, opened, after_path, after_fd)
        )
        or not same_view(before, after_path)
        or not same_view(opened, after_fd)
        or not same_file_views(before, opened)
        or not same_file_views(after_path, after_fd)
    ):
        raise SafeError("STAT_CHANGED")
    return after_fd


def regular_stat(path, *, single_link=True):
    """Windows returns checked handle evidence; POSIX keeps no-follow lstat."""
    before = os.lstat(path)
    if not _regular(before, single_link):
        raise SafeError("STAT_UNSAFE_FILE")
    if not WINDOWS:
        return before
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(path, flags)
    try:
        return checked_fd_stat(path, fd, path_before=before, single_link=single_link)
    finally:
        os.close(fd)


def own_write_close_matches(before, after):
    """Only our write-handle close may publish a later Windows ChangeTime.

    The last live-fd snapshot is fully checked before closing. Bind its identity,
    content metadata and link count to a new checked handle after close, then
    use that new full ChangeTime baseline for every later check. No such
    transition is permitted for read-only source/configuration handles.
    """
    keys = FIELDS if not WINDOWS else tuple(k for k in FIELDS if k != "st_ctime_ns")
    return all(getattr(before, key) == getattr(after, key) for key in keys) and (
        getattr(before, "st_birthtime_ns", before.st_ctime_ns)
        == getattr(after, "st_birthtime_ns", after.st_ctime_ns)
    )
