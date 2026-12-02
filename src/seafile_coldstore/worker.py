"""Fixed installed data worker. No account credentials, source deletion or code input."""

from __future__ import annotations
import argparse, json, os, re, shutil, sys
from .errors import SafeError
from . import _transfer, _restore

MAX_JOB = 65536
MARKER = _restore.RELAY_COMMIT


def strict_object(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise SafeError("DUPLICATE_JSON_KEY")
            out[k] = v
        return out

    try:
        if len(raw) > MAX_JOB:
            raise SafeError("INPUT_TOO_LARGE")
        result = json.loads(raw, object_pairs_hook=pairs)
        if not isinstance(result, dict):
            raise SafeError("INVALID_INPUT")
        return result
    except (ValueError, RecursionError, UnicodeError):
        raise SafeError("INVALID_JSON") from None


def bind_network(cfg):
    from .network import Origin, Deadline

    deadline = Deadline(cfg.operation_timeout_s)

    class BoundOrigin:
        def __init__(self, origin):
            self.origin = origin
            self.scheme, self.host, self.port = origin.scheme, origin.host, origin.port

        @classmethod
        def parse(cls, url, *ignored_args, **ignored):
            # The core's private loopback test flag is deliberately ignored.
            return cls(
                Origin.parse(url, allow_private_network=cfg.allow_private_network)
            )

        def __eq__(self, other):
            return isinstance(other, BoundOrigin) and self.origin == other.origin

        def connect(self, _legacy_timeout):
            # The legacy socket idle timeout is not the overall file budget.
            return self.origin.connect(deadline.remaining())

    _transfer.Origin = _restore.Origin = BoundOrigin


def validate_job(cfg, job):
    from .paths import validate_relative
    from .network import validate_link

    if not isinstance(job, dict):
        raise SafeError("INVALID_INPUT")
    allowed = {
        "action",
        "root_alias",
        "relative_path",
        "operation_id",
        "archive_id",
        "cloud_path",
        "link",
        "size",
        "fingerprint",
        "server_file_id",
    }
    if set(job) - allowed:
        raise SafeError("UNKNOWN_ARGUMENT")
    if job.get("action") not in {
        "inspect",
        "upload",
        "verify",
        "restore",
        "restore_relay",
        "send_relay",
    }:
        raise SafeError("INVALID_ACTION")
    if not isinstance(job.get("root_alias"), str) or job["root_alias"] not in cfg.roots:
        raise SafeError("UNKNOWN_ROOT")
    validate_relative(job.get("relative_path"))
    root = cfg.roots[job["root_alias"]]
    if job["action"] == "inspect":
        return root
    for key in ("operation_id", "archive_id"):
        if not isinstance(job.get(key), str) or not re.fullmatch(
            "[a-f0-9]{32}", job[key]
        ):
            raise SafeError("INVALID_ID")
    if type(job.get("size")) is not int or not 0 <= job["size"] <= cfg.max_file_bytes:
        raise SafeError("FILE_SIZE_LIMIT")
    if (
        job.get("cloud_path")
        != cfg.cloud_prefix + "/" + job["archive_id"] + "/payload.bin"
    ):
        raise SafeError("CLOUD_PATH_DENIED")
    if job["action"] != "restore_relay":
        validate_link(
            job.get("link"), cfg, "upload" if job["action"] == "upload" else "download"
        )
    if job["action"] in {"verify", "restore", "restore_relay", "send_relay"}:
        if not isinstance(job.get("server_file_id"), str) or not re.fullmatch(
            "[A-Za-z0-9_.:-]{1,256}", job["server_file_id"]
        ):
            raise SafeError("INVALID_FILE_ID")
    if job["action"] in {"upload", "verify"}:
        fp = job.get("fingerprint")
        fields = {"dev", "ino", "size", "mtime_ns", "ctime_ns", "mode", "nlink"}
        if (
            not isinstance(fp, dict)
            or set(fp) != fields
            or any(type(v) is not int for v in fp.values())
            or fp["size"] != job["size"]
        ):
            raise SafeError("INVALID_SOURCE_IDENTITY")
    return root


def safe_receipt(result):
    """Never return absolute source/destination/partial paths or capability URLs."""
    keys = {
        "status",
        "expected_size",
        "verified_offset",
        "verified_from_offset",
        "comparison",
        "source_fingerprint",
        "hash_operations",
        "source_delete_operations",
        "file_bytes_sent",
        "restored_size",
        "bytes_written_this_attempt",
        "http_status",
        "final_fingerprint",
    }
    return {k: v for k, v in result.items() if k in keys}


def run(cfg, job, stream=None):
    from .paths import resolve_local, stat_source, check_source, open_source
    from .state import StateStore

    root = validate_job(cfg, job)
    action = job["action"]
    alias = job["root_alias"]
    relative = job["relative_path"]
    bind_network(cfg)
    if action == "send_relay":
        raise SafeError("WRONG_WORKER_MODE")
    if root.kind != "local":
        raise SafeError("WORKER_ROOT_MUST_BE_LOCAL")
    writing = action in {"restore", "restore_relay"}
    path = resolve_local(cfg, alias, relative, for_write=writing)
    if action == "inspect":
        with open_source(cfg, alias, relative) as handle:
            value = stat_source(path)
            if value["size"] > cfg.max_file_bytes:
                raise SafeError("FILE_SIZE_LIMIT")
            if value["ino"] != os.fstat(handle.fileno()).st_ino:
                raise SafeError("SOURCE_CHANGED")
            return {
                "status": "SOURCE_INSPECTED",
                "fingerprint": {
                    k: value[k]
                    for k in (
                        "dev",
                        "ino",
                        "size",
                        "mtime_ns",
                        "ctime_ns",
                        "mode",
                        "nlink",
                    )
                },
                "size": value["size"],
                "allocated_bytes": value["allocated"],
            }
    if action == "upload" and not cfg.allow_backup:
        raise SafeError("BACKUP_DISABLED")
    if writing and not cfg.allow_restore:
        raise SafeError("RESTORE_DISABLED")
    cloud = {
        "repo_id": cfg.repo_id,
        "file_path": job["cloud_path"],
        "server_file_id": job.get("server_file_id"),
    }
    base = {
        "action": action,
        "allowed_origin": cfg.origin,
        "cloud": cloud,
        "timeout_seconds": min(60, cfg.operation_timeout_s),
    }
    if writing:
        if shutil.disk_usage(path.parent).free < job["size"] + cfg.min_free_bytes:
            raise SafeError("INSUFFICIENT_FREE_SPACE")
        # Reserve even failed transfers. No model-controlled quota reset exists.
        StateStore(cfg).reserve_budget("restore", job["operation_id"], job["size"])
        base.update(
            action="receive_relay" if action == "restore_relay" else "restore",
            expected_size=job["size"],
            committed_size=job["size"],
            controller_version_confirmed=True,
            destination={"path": str(path), "allowed_root": str(root.path)},
        )
        if action == "restore":
            base["link"] = job["link"]
        return safe_receipt(_restore.run_job(base, input_stream=stream))
    check_source(
        path, {**job["fingerprint"], "allocated": stat_source(path)["allocated"]}
    )
    StateStore(cfg).reserve_budget("backup", job["operation_id"], job["size"])

    class GuardedSource:
        def __init__(self, spec):
            self.path = str(path)
            self.expected_size = job["size"]
            self.handle = open_source(cfg, alias, relative)
            self.initial = _transfer.fingerprint(os.fstat(self.handle.fileno()))
            if self.initial != job["fingerprint"]:
                self.handle.close()
                raise _transfer.TransferFailure(
                    "SOURCE_CHANGED", "Source identity changed."
                )

        def check(self):
            if _transfer.fingerprint(os.fstat(self.handle.fileno())) != self.initial:
                raise _transfer.TransferFailure(
                    "SOURCE_CHANGED", "Source identity changed."
                )
            try:
                if {
                    k: v
                    for k, v in stat_source(resolve_local(cfg, alias, relative)).items()
                    if k != "allocated"
                } != self.initial:
                    raise _transfer.TransferFailure(
                        "SOURCE_CHANGED", "Source identity changed."
                    )
            except SafeError:
                raise _transfer.TransferFailure(
                    "SOURCE_CHANGED", "Source identity changed."
                ) from None

        def read(self, count):
            self.check()
            data = self.handle.read(count)
            self.check()
            return data

        def seek(self, offset):
            self.check()
            self.handle.seek(offset)

        def close(self):
            self.handle.close()

    _transfer.StableSource = GuardedSource
    base.update(
        link=job["link"],
        source={
            "path": str(path),
            "allowed_root": str(root.path),
            "expected_size": job["size"],
            "expected_fingerprint": job["fingerprint"],
        },
    )
    if action == "upload":
        base.update(
            filename="payload.bin",
            form_fields={
                "parent_dir": job["cloud_path"].rsplit("/", 1)[0],
                "replace": "0",
            },
        )
    else:
        # Public callers cannot supply resume; every verification begins at zero.
        base.update(committed_size=job["size"], controller_version_confirmed=True)
    return safe_receipt(_transfer.run_job(base))


def send_relay(cfg, job):
    root = validate_job(cfg, job)
    if job["action"] != "send_relay" or not cfg.allow_restore or not root.write:
        raise SafeError("RESTORE_DISABLED")
    if root.kind != "ssh":
        raise SafeError("RELAY_REQUIRES_SSH_ROOT")
    bind_network(cfg)
    base = {
        "allowed_origin": cfg.origin,
        "link": job["link"],
        "cloud": {
            "repo_id": cfg.repo_id,
            "file_path": job["cloud_path"],
            "server_file_id": job["server_file_id"],
        },
        "expected_size": job["size"],
        "committed_size": job["size"],
        "controller_version_confirmed": True,
        "timeout_seconds": min(60, cfg.operation_timeout_s),
    }
    # Validate HTTP headers before emitting a receiver job or any file bytes.
    download = _restore.Download(base)
    try:
        frame = {k: v for k, v in job.items() if k != "link"}
        frame.update(action="restore_relay", root_alias=root.remote_root_alias)
        raw = json.dumps(frame, ensure_ascii=True).encode() + b"\n"
        if len(raw) > MAX_JOB:
            raise SafeError("INPUT_TOO_LARGE")
        _restore._write_all(sys.stdout.buffer, raw)
        count = 0
        for chunk in download.chunks():
            _restore._write_all(sys.stdout.buffer, chunk)
            count += len(chunk)
        _restore._write_all(sys.stdout.buffer, MARKER)
        sys.stdout.buffer.flush()
        return {"status": "RELAY_SENT", "bytes_sent": count}
    finally:
        download.close()


def main(argv=None):
    from .config import load_config

    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--receive-relay", action="store_true")
    parser.add_argument("--send-relay", action="store_true")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        raw = (
            sys.stdin.buffer.readline(MAX_JOB + 1)
            if args.receive_relay
            else sys.stdin.buffer.read(MAX_JOB + 1)
        )
        job = strict_object(raw)
        result = (
            send_relay(cfg, job)
            if args.send_relay
            else run(cfg, job, sys.stdin.buffer if args.receive_relay else None)
        )
    except SafeError as e:
        result = {"status": e.code}
    except Exception:
        result = {"status": "WORKER_FAILED"}
    sink = sys.stderr if args.send_relay else sys.stdout
    print(json.dumps(result, ensure_ascii=True), file=sink, flush=True)
    return (
        0
        if result.get("status")
        in {
            "SOURCE_INSPECTED",
            "UPLOAD_RESPONSE_OK_NEEDS_PROBE",
            "BYTE_COMPARE_PASS_NEEDS_FINAL_OBJECT_PROBE",
            "RESTORED_NO_CLOBBER_NEEDS_CONTROLLER_CONFIRMATION",
            "RELAY_SENT",
        }
        else 2
    )


if __name__ == "__main__":
    raise SystemExit(main())
