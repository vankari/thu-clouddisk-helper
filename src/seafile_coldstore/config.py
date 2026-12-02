"""Strict operator policy. Tool arguments cannot replace these boundaries."""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from types import MappingProxyType
from typing import Mapping
import uuid

from .errors import SafeError

CONFIG_BYTES = 65536
ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,127}\Z")


def strict_json(data):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise SafeError("DUPLICATE_JSON_KEY")
            result[k] = v
        return result

    try:
        return json.loads(
            data,
            object_pairs_hook=pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(SafeError("INVALID_JSON")),
        )
    except (ValueError, TypeError, RecursionError):
        raise SafeError("INVALID_JSON") from None


def cloud_path(value, *, nonroot=False):
    if not isinstance(value, str) or len(value.encode("utf-8")) > 4096:
        raise SafeError("INVALID_CLOUD_PATH")
    if (
        not value.startswith("/")
        or "\\" in value
        or "%" in value
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise SafeError("INVALID_CLOUD_PATH")
    if value != "/" and (
        value.endswith("/") or any(x in ("", ".", "..") for x in value[1:].split("/"))
    ):
        raise SafeError("INVALID_CLOUD_PATH")
    if nonroot and value == "/":
        raise SafeError("INVALID_CLOUD_PATH")
    return value


def _absolute_local(value):
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 4096
        or any(ord(c) < 32 for c in value)
    ):
        raise SafeError("INVALID_POLICY_PATH")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise SafeError("INVALID_POLICY_PATH")
    path = Path(os.path.abspath(path))
    current = path
    while True:
        try:
            meta = current.lstat()
        except FileNotFoundError:
            pass
        except OSError:
            raise SafeError("INVALID_POLICY_PATH") from None
        else:
            if (
                stat.S_ISLNK(meta.st_mode)
                or getattr(meta, "st_file_attributes", 0) & 0x400
            ):
                raise SafeError("POLICY_PATH_ALIAS_REJECTED")
            if current != path and not stat.S_ISDIR(meta.st_mode):
                raise SafeError("INVALID_POLICY_PATH")
        if current.parent == current:
            break
        current = current.parent
    if os.path.normcase(os.path.realpath(path)) != os.path.normcase(str(path)):
        raise SafeError("POLICY_PATH_ALIAS_REJECTED")
    return path


def _boolean(obj, name, default=False):
    value = obj.get(name, default)
    if type(value) is not bool:
        raise SafeError("INVALID_POLICY_BOOLEAN")
    return value


def _integer(obj, name, default, minimum, maximum):
    value = obj.get(name, default)
    if type(value) is not int or not minimum <= value <= maximum:
        raise SafeError("INVALID_POLICY_LIMIT")
    return value


def _remote_path(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"/[A-Za-z0-9_./-]{1,4095}", value
    ):
        raise SafeError("INVALID_REMOTE_POLICY")
    if str(PurePosixPath(value)) != value or any(
        x in (".", "..", "") for x in value[1:].split("/")
    ):
        raise SafeError("INVALID_REMOTE_POLICY")
    return value


@dataclasses.dataclass(frozen=True)
class Root:
    kind: str
    path: Path | None = None
    read: bool = False
    write: bool = False
    ssh_target: str | None = None
    remote_root_alias: str | None = None
    remote_python: str = "/usr/bin/python3"
    remote_config: str | None = None


@dataclasses.dataclass(frozen=True)
class Config:
    origin: str
    repo_id: str
    cloud_prefix: str
    state_dir: Path
    roots: Mapping[str, Root]
    protected_paths: tuple[str, ...] = ()
    allow_private_network: bool = False
    allow_backup: bool = False
    allow_restore: bool = False
    max_file_bytes: int = 1024**3
    max_total_backup_bytes: int = 10 * 1024**3
    max_total_restore_bytes: int = 10 * 1024**3
    max_records: int = 256
    operation_timeout_s: int = 900
    min_free_bytes: int = 64 * 1024**2
    token_env: str = "SEAFILE_API_TOKEN"
    session_env: str = "SEAFILE_SESSION_ID"
    csrf_env: str = "SEAFILE_CSRF_TOKEN"
    config_path: Path | None = None

    def snapshot(self):
        result = {}
        for f in dataclasses.fields(self):
            value = getattr(self, f.name)
            if f.name == "roots":
                value = {
                    name: {
                        k: str(v) if isinstance(v, Path) else v
                        for k, v in dataclasses.asdict(root).items()
                    }
                    for name, root in value.items()
                }
            elif isinstance(value, Path):
                value = str(value)
            elif isinstance(value, tuple):
                value = list(value)
            result[f.name] = value
        return result


def load_config(path) -> Config:
    from .network import Origin

    try:
        config_path = _absolute_local(os.path.abspath(os.fspath(path)))
        before = config_path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > CONFIG_BYTES:
            raise SafeError("INVALID_CONFIG_FILE")
        fd = os.open(
            config_path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0),
        )
        with os.fdopen(fd, "rb") as stream:
            from .statview import checked_fd_stat, same_view

            try:
                opened = checked_fd_stat(
                    config_path, stream.fileno(), path_before=before
                )
            except SafeError:
                raise SafeError("CONFIG_CHANGED") from None
            raw = stream.read(CONFIG_BYTES + 1)
            try:
                after = checked_fd_stat(
                    config_path, stream.fileno(), path_before=before
                )
            except SafeError:
                raise SafeError("CONFIG_CHANGED") from None
        if (
            len(raw) > CONFIG_BYTES
            or not same_view(opened, after)
            or not same_view(before, config_path.lstat())
        ):
            raise SafeError("CONFIG_CHANGED")
        data = strict_json(raw.decode("utf-8"))
        allowed = {f.name for f in dataclasses.fields(Config)} - {"config_path"}
        if not isinstance(data, dict) or set(data) - allowed:
            raise SafeError("UNKNOWN_CONFIG_FIELD")
        for key in ("origin", "repo_id", "cloud_prefix", "state_dir", "roots"):
            if key not in data:
                raise SafeError("MISSING_CONFIG_FIELD")
        private = _boolean(data, "allow_private_network")
        origin = Origin.parse(data["origin"], allow_private_network=private)
        from urllib.parse import urlsplit

        u = urlsplit(data["origin"])
        if u.path not in ("", "/") or u.query or u.fragment:
            raise SafeError("INVALID_ORIGIN")
        canonical_origin = origin.url
        repo_id = str(uuid.UUID(data["repo_id"]))
        prefix = cloud_path(data["cloud_prefix"], nonroot=True)
        state = _absolute_local(data["state_dir"])
        if state == Path(state.anchor) or (state.exists() and not state.is_dir()):
            raise SafeError("INVALID_STATE_DIRECTORY")
        raw_roots = data["roots"]
        if not isinstance(raw_roots, dict) or not 1 <= len(raw_roots) <= 64:
            raise SafeError("INVALID_ROOTS")
        roots = {}
        for alias, spec in raw_roots.items():
            if not ALIAS.fullmatch(alias) or not isinstance(spec, dict):
                raise SafeError("INVALID_ROOT")
            if set(spec) - {f.name for f in dataclasses.fields(Root)}:
                raise SafeError("UNKNOWN_ROOT_FIELD")
            kind = spec.get("kind", "local")
            common = dict(
                kind=kind, read=_boolean(spec, "read"), write=_boolean(spec, "write")
            )
            if kind == "local":
                if set(spec).intersection(
                    {
                        "ssh_target",
                        "remote_root_alias",
                        "remote_python",
                        "remote_config",
                    }
                ):
                    raise SafeError("INVALID_LOCAL_ROOT")
                local = _absolute_local(spec.get("path"))
                if not local.is_dir():
                    raise SafeError("LOCAL_ROOT_NOT_DIRECTORY")
                roots[alias] = Root(path=local, **common)
            elif kind == "ssh":
                if (
                    "path" in spec
                    or not ALIAS.fullmatch(str(spec.get("ssh_target", "")))
                    or not ALIAS.fullmatch(str(spec.get("remote_root_alias", "")))
                ):
                    raise SafeError("INVALID_SSH_ROOT")
                roots[alias] = Root(
                    ssh_target=spec["ssh_target"],
                    remote_root_alias=spec["remote_root_alias"],
                    remote_python=_remote_path(
                        spec.get("remote_python", "/usr/bin/python3")
                    ),
                    remote_config=_remote_path(spec.get("remote_config")),
                    **common,
                )
            else:
                raise SafeError("INVALID_ROOT_KIND")
        protected = data.get("protected_paths", [])
        if not isinstance(protected, list) or len(protected) > 4096:
            raise SafeError("INVALID_PROTECTED_PATHS")
        protected = tuple(
            dict.fromkeys(
                [str(_absolute_local(p)) for p in protected]
                + [str(config_path), str(state)]
            )
        )
        values = dict(
            origin=canonical_origin,
            repo_id=repo_id,
            cloud_prefix=prefix,
            state_dir=state,
            roots=MappingProxyType(roots),
            protected_paths=protected,
            config_path=config_path,
            allow_private_network=private,
            allow_backup=_boolean(data, "allow_backup"),
            allow_restore=_boolean(data, "allow_restore"),
        )
        for name, default, low, high in [
            ("max_file_bytes", 1024**3, 1, 1024**4),
            ("max_total_backup_bytes", 10 * 1024**3, 1, 1024**5),
            ("max_total_restore_bytes", 10 * 1024**3, 1, 1024**5),
            ("max_records", 256, 1, 4096),
            ("operation_timeout_s", 900, 1, 7200),
            ("min_free_bytes", 64 * 1024**2, 0, 1024**4),
        ]:
            values[name] = _integer(data, name, default, low, high)
        for name, default in [
            ("token_env", "SEAFILE_API_TOKEN"),
            ("session_env", "SEAFILE_SESSION_ID"),
            ("csrf_env", "SEAFILE_CSRF_TOKEN"),
        ]:
            value = data.get(name, default)
            if not isinstance(value, str) or not ENV_NAME.fullmatch(value):
                raise SafeError("INVALID_CREDENTIAL_ENV_NAME")
            values[name] = value
        return Config(**values)
    except SafeError:
        raise
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, AttributeError):
        raise SafeError("INVALID_CONFIG") from None
