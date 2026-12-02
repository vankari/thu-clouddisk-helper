"""Confinement beneath operator-configured roots, never caller-provided roots.

Configured directories must be trusted. POSIX reads walk directory handles;
Windows rejects reparse points and checks identities but cannot defeat a
malicious process running with the same filesystem authority.
"""

from __future__ import annotations

import os
import stat
import unicodedata
from pathlib import Path
from typing import BinaryIO

from .errors import SafeError
from .statview import regular_stat, checked_fd_stat

_RESERVED = {"CON", "PRN", "AUX", "NUL", "CLOCK$", "CONIN$", "CONOUT$"} | {
    prefix + digit for prefix in ("COM", "LPT") for digit in "123456789¹²³"
}
_FIELDS = ("dev", "ino", "size", "mtime_ns", "ctime_ns", "mode", "nlink", "allocated")


def validate_relative(value: str) -> str:
    if not isinstance(value, str):
        raise SafeError("INVALID_RELATIVE_PATH")
    try:
        valid_size = 0 < len(value.encode("utf-8")) <= 1024
    except UnicodeError:
        valid_size = False
    if (
        not valid_size
        or "\\" in value
        or ":" in value
        or any(unicodedata.category(c) in ("Cc", "Cs") for c in value)
    ):
        raise SafeError("INVALID_RELATIVE_PATH")
    parts = value.split("/")
    for part in parts:
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if (
            part in ("", ".", "..")
            or part.endswith((" ", "."))
            or stem in _RESERVED
            or len(part.encode("utf-8")) > 255
        ):
            raise SafeError("INVALID_RELATIVE_PATH")
    return value


def _plain(path: Path) -> os.stat_result:
    try:
        s = path.lstat()
    except OSError:
        raise SafeError("PATH_UNAVAILABLE") from None
    if stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
        raise SafeError("PATH_ALIAS_REJECTED")
    return s


def _ancestors(path: Path, *, directory: bool = False) -> dict[Path, tuple[int, int]]:
    if not path.is_absolute():
        raise SafeError("ABSOLUTE_CONFIG_PATH_REQUIRED")
    identities = {}
    for p in reversed((path, *path.parents)):
        s = _plain(p)
        if p != path or directory:
            if not stat.S_ISDIR(s.st_mode):
                raise SafeError("PARENT_NOT_DIRECTORY")
        identities[p] = (s.st_dev, s.st_ino)
    try:
        if os.path.normcase(os.path.realpath(path)) != os.path.normcase(str(path)):
            raise SafeError("PATH_ALIAS_REJECTED")
    except (OSError, ValueError):
        raise SafeError("PATH_UNAVAILABLE") from None
    return identities


def _key(path: Path) -> str:
    return os.path.normpath(str(path)).casefold()


def _inside(path: Path, root: Path) -> bool:
    try:
        return os.path.commonpath([_key(path), _key(root)]) == _key(root)
    except ValueError:
        return False


def _root(cfg, alias: str, *, write: bool):
    if not isinstance(alias, str) or alias not in cfg.roots:
        raise SafeError("UNKNOWN_ROOT")
    root = cfg.roots[alias]
    if root.kind != "local" or root.path is None:
        raise SafeError("LOCAL_ROOT_REQUIRED")
    if (root.write if write else root.read) is not True:
        raise SafeError("ROOT_PERMISSION_DENIED")
    path = Path(root.path)
    if not path.is_absolute() or path == Path(path.anchor):
        raise SafeError("UNSAFE_ROOT")
    _ancestors(path, directory=True)
    return root, path


def _reject_protected(cfg, path: Path) -> None:
    protected = list(cfg.protected_paths) + [cfg.state_dir]
    config_path = getattr(cfg, "config_path", None)
    if config_path is not None:
        protected.append(config_path)
    for p in protected:
        if _inside(path, Path(p)):
            raise SafeError("PROTECTED_PATH")


def resolve_local(cfg, alias: str, relative: str, for_write: bool = False) -> Path:
    if type(for_write) is not bool:
        raise SafeError("INVALID_PATH_MODE")
    value = validate_relative(relative)
    _, root = _root(cfg, alias, write=for_write)
    path = root.joinpath(*value.split("/"))
    if not _inside(path, root) or path == root:
        raise SafeError("PATH_OUTSIDE_ROOT")
    _reject_protected(cfg, path)
    if for_write:
        _ancestors(path.parent, directory=True)
        try:
            path.lstat()
        except FileNotFoundError:
            return path
        except OSError:
            raise SafeError("PATH_UNAVAILABLE") from None
        raise SafeError("TARGET_EXISTS")
    stat_source(path)
    return path


def metadata(s: os.stat_result) -> dict:
    return dict(
        dev=s.st_dev,
        ino=s.st_ino,
        size=s.st_size,
        mtime_ns=s.st_mtime_ns,
        ctime_ns=s.st_ctime_ns,
        mode=s.st_mode,
        nlink=s.st_nlink,
        allocated=s.st_blocks * 512 if hasattr(s, "st_blocks") else None,
    )


def stat_source(path: Path) -> dict:
    path = Path(path)
    _ancestors(path)
    s = _plain(path)
    if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
        raise SafeError("SOURCE_NOT_SINGLE_REGULAR_FILE")
    return metadata(regular_stat(path))


def check_source(path: Path, expected: dict) -> None:
    observed = stat_source(path)
    if not isinstance(expected, dict) or any(
        key not in expected or observed[key] != expected[key] for key in _FIELDS
    ):
        raise SafeError("SOURCE_CHANGED")


def open_source(cfg, alias: str, relative: str) -> BinaryIO:
    """Open an audited source without following any child symlink on POSIX."""
    path = resolve_local(cfg, alias, relative)
    before = stat_source(path)
    _, root = _root(cfg, alias, write=False)
    parent_ids = _ancestors(path.parent, directory=True)
    fd = None
    directory_fd = None
    try:
        if os.name != "nt" and os.open in os.supports_dir_fd:
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            directory_fd = os.open(root, directory_flags)
            s = os.fstat(directory_fd)
            if (s.st_dev, s.st_ino) != parent_ids[root]:
                raise SafeError("SOURCE_CHANGED")
            components = validate_relative(relative).split("/")
            for component in components[:-1]:
                child = os.open(component, directory_flags, dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = child
            fd = os.open(
                components[-1],
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory_fd,
            )
        else:
            fd = os.open(
                path,
                os.O_RDONLY
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0),
            )
        if metadata(checked_fd_stat(path, fd)) != before:
            raise SafeError("SOURCE_CHANGED")
        for p, expected in parent_ids.items():
            s = _plain(p)
            if (s.st_dev, s.st_ino) != expected or not stat.S_ISDIR(s.st_mode):
                raise SafeError("SOURCE_CHANGED")
        check_source(path, before)
        handle = os.fdopen(fd, "rb", buffering=0)
        fd = None
        return handle
    except OSError:
        raise SafeError("SOURCE_OPEN_FAILED") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory_fd is not None:
            os.close(directory_fd)
