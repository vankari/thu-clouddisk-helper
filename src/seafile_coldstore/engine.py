"""Archive workflows. Tools accept identifiers, never credentials, URLs or roots."""

from __future__ import annotations
import datetime, json, functools, stat
from .errors import SafeError
from .paths import validate_relative
from .state import StateStore
from .transport import WorkerClient


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def bounded_operation(method):
    @functools.wraps(method)
    def call(self, *args, **kwargs):
        from .network import Deadline

        with self.store.operation():
            prior = self._deadline
            prior_worker = getattr(self.worker, "deadline", None)
            prior_api = (
                getattr(self._api, "_deadline", None) if self._api is not None else None
            )
            self._deadline = prior or Deadline(self.cfg.operation_timeout_s)
            self.worker.deadline = self._deadline
            try:
                return method(self, *args, **kwargs)
            finally:
                if self._api is not None:
                    self._api._deadline = prior_api
                self.worker.deadline = prior_worker
                self._deadline = prior

    return call


class Engine:
    def __init__(self, cfg, config_path=None, *, api=None, worker=None):
        self.cfg = cfg
        self.store = StateStore(cfg)
        self._api = api
        self._deadline = None
        self.worker = worker or WorkerClient(cfg, config_path or cfg.config_path)

    @property
    def api(self):
        if self._api is None:
            from .api import SeafileAPI

            self._api = SeafileAPI(self.cfg)
        if self._deadline is not None:
            self._api._deadline = self._deadline
        return self._api

    def _root(self, alias, relative, writing=False):
        if not isinstance(alias, str) or alias not in self.cfg.roots:
            raise SafeError("UNKNOWN_ROOT")
        validate_relative(relative)
        root = self.cfg.roots[alias]
        if not (root.write if writing else root.read):
            raise SafeError("ROOT_PERMISSION_DENIED")
        return root

    def status(self):
        return {
            "status": "READY",
            "version": "0.1.0",
            "source_deletion_supported": False,
            "roots": {
                k: {"kind": v.kind, "read": v.read, "write": v.write}
                for k, v in self.cfg.roots.items()
            },
            "backup_enabled": self.cfg.allow_backup,
            "restore_enabled": self.cfg.allow_restore,
            "usage": self.store.usage(),
            "network_listener": False,
        }

    @bounded_operation
    def inspect_file(self, root_alias, relative_path):
        self._root(root_alias, relative_path)
        result = self.worker.run(
            root_alias, {"action": "inspect", "relative_path": relative_path}
        )
        if result.get("status") != "SOURCE_INSPECTED":
            raise SafeError("SOURCE_INSPECTION_FAILED")
        if (
            type(result.get("size")) is not int
            or not 0 <= result["size"] <= self.cfg.max_file_bytes
        ):
            raise SafeError("FILE_SIZE_LIMIT")
        return {
            "status": "SOURCE_INSPECTED",
            "root_alias": root_alias,
            "relative_path": relative_path,
            "size": result["size"],
            "allocated_bytes": result.get("allocated_bytes"),
            "fingerprint": result["fingerprint"],
        }

    @bounded_operation
    def plan_backup(self, root_alias, relative_path):
        with self.store.operation():
            source = self.inspect_file(root_alias, relative_path)
            record = {
                "kind": "archive",
                "status": "PLANNED",
                "source": source,
                "created_at": now(),
                "policy": self.cfg.snapshot(),
                "repo_id": self.cfg.repo_id,
                "cloud_prefix": self.cfg.cloud_prefix,
                "source_deleted": False,
            }
            identity = self.store.create(record)
            record["cloud_path"] = (
                self.cfg.cloud_prefix + "/" + identity + "/payload.bin"
            )
            self.store.update(identity, record)
            return {
                "status": "PLANNED",
                "archive_id": identity,
                "source": source,
                "source_deleted": False,
            }

    def _archive(self, identity):
        record = self.store.load(identity)
        if (
            record.get("kind") != "archive"
            or record.get("repo_id") != self.cfg.repo_id
            or record.get("cloud_prefix") != self.cfg.cloud_prefix
            or record.get("cloud_path")
            != self.cfg.cloud_prefix + "/" + identity + "/payload.bin"
        ):
            raise SafeError("ARCHIVE_POLICY_MISMATCH")
        return record

    def archive_status(self, archive_id):
        record = self._archive(archive_id)
        return {
            "archive_id": archive_id,
            "status": record["status"],
            "size": record["source"]["size"],
            "source_root_alias": record["source"]["root_alias"],
            "source_relative_path": record["source"]["relative_path"],
            "server_file_id": record.get("server_file_id"),
            "verified_at": record.get("verified_at"),
            "source_deleted": False,
            "error_code": record.get("error_code"),
        }

    def _base(self, identity, record, operation_id=None):
        source = record["source"]
        return {
            "archive_id": identity,
            "operation_id": operation_id or identity,
            "relative_path": source["relative_path"],
            "cloud_path": record["cloud_path"],
            "size": source["size"],
            "fingerprint": source["fingerprint"],
        }

    @staticmethod
    def _committed(probe, size, identity=None):
        return (
            probe.get("exists") is True
            and probe.get("committed") is True
            and probe.get("size") == size
            and bool(probe.get("server_file_id"))
            and (identity is None or probe["server_file_id"] == identity)
        )

    def _verify(self, identity, record, probe, operation_id=None):
        job = self._base(identity, record, operation_id)
        job.update(
            action="verify",
            link=self.api.download_link(record["cloud_path"]),
            server_file_id=probe["server_file_id"],
        )
        result = self.worker.run(record["source"]["root_alias"], job)
        size = record["source"]["size"]
        if (
            result.get("status") != "BYTE_COMPARE_PASS_NEEDS_FINAL_OBJECT_PROBE"
            or result.get("verified_from_offset") != 0
            or result.get("verified_offset") != size
            or result.get("comparison") != "FULL_FILE_BYTES_EQUAL"
            or result.get("source_fingerprint") != record["source"]["fingerprint"]
        ):
            raise SafeError("FULL_FILE_VERIFICATION_FAILED")
        after = self.api.probe(record["cloud_path"])
        if not self._committed(after, size, probe["server_file_id"]):
            raise SafeError("CLOUD_VERSION_CHANGED")
        return result

    @bounded_operation
    def backup(self, archive_id):
        if not self.cfg.allow_backup:
            raise SafeError("BACKUP_DISABLED")
        with self.store.operation():
            record = self._archive(archive_id)
            if record.get("status") == "VERIFIED":
                return self.archive_status(archive_id)
            if record.get("policy") != self.cfg.snapshot():
                raise SafeError("PLAN_POLICY_CHANGED")
            self._root(
                record["source"]["root_alias"], record["source"]["relative_path"]
            )
            attempt = self.store.create(
                {
                    "kind": "backup_attempt",
                    "archive_id": archive_id,
                    "status": "STARTED",
                }
            )
            self.store.reserve_budget("backup", attempt, record["source"]["size"])
            record.update(
                status="BACKUP_IN_PROGRESS",
                attempt_started_at=now(),
                last_attempt_id=attempt,
            )
            self.store.update(archive_id, record)
            try:
                parent = record["cloud_path"].rsplit("/", 1)[0]
                self.api.ensure_directory(parent)
                probe = self.api.probe(record["cloud_path"])
                if not probe.get("exists"):
                    if probe.get("authoritative_absence") is not True:
                        raise SafeError("AUTHORITATIVE_ABSENCE_REQUIRED")
                    job = self._base(archive_id, record, attempt)
                    job.update(action="upload", link=self.api.upload_link(parent))
                    # Exactly one POST attempt. Even UNKNOWN_COMMIT is reconciled first.
                    self.worker.run(record["source"]["root_alias"], job)
                    probe = self.api.probe(record["cloud_path"])
                if not self._committed(probe, record["source"]["size"]):
                    raise SafeError("UPLOAD_UNCONFIRMED_NO_AUTOMATIC_RETRY")
                self._verify(archive_id, record, probe, attempt)
                manifest = {
                    "schema_version": 1,
                    "archive_id": archive_id,
                    "created_at": record["created_at"],
                    "repo_id": self.cfg.repo_id,
                    "cloud_path": record["cloud_path"],
                    "server_file_id": probe["server_file_id"],
                    "size": record["source"]["size"],
                    "source_root_alias": record["source"]["root_alias"],
                    "source_relative_path": record["source"]["relative_path"],
                    "source_fingerprint": record["source"]["fingerprint"],
                    "verification": "FULL_FILE_BYTES_EQUAL_FROM_ZERO",
                    "source_deleted": False,
                    "credentials_persisted": False,
                    "restore": "Use fixed repository/path/file ID/size to request a fresh capability. Never overwrite an existing destination.",
                }
                metadata = self.api.upload_metadata(
                    parent + "/manifest.json",
                    json.dumps(manifest, sort_keys=True, ensure_ascii=True).encode(),
                )
                record.update(
                    status="VERIFIED",
                    server_file_id=probe["server_file_id"],
                    metadata_file_id=metadata["server_file_id"],
                    verified_at=now(),
                    verification=manifest["verification"],
                )
                record.pop("error_code", None)
                self.store.update(archive_id, record)
                self.store.update(
                    attempt,
                    {
                        "kind": "backup_attempt",
                        "archive_id": archive_id,
                        "status": "VERIFIED",
                        "completed_at": now(),
                    },
                )
                return self.archive_status(archive_id)
            except Exception as error:
                code = (
                    error.code
                    if isinstance(error, SafeError)
                    else "BACKUP_STOPPED_UNKNOWN_STATE"
                )
                record.update(status="STOPPED_SOURCE_RETAINED", error_code=code)
                self.store.update(archive_id, record)
                self.store.update(
                    attempt,
                    {
                        "kind": "backup_attempt",
                        "archive_id": archive_id,
                        "status": "STOPPED",
                        "error_code": code,
                    },
                )
                raise SafeError(code) from None

    @bounded_operation
    def verify_archive(self, archive_id):
        if not self.cfg.allow_backup:
            raise SafeError("BACKUP_DISABLED")
        with self.store.operation():
            record = self._archive(archive_id)
            if record.get("status") != "VERIFIED":
                raise SafeError("ARCHIVE_NOT_VERIFIED")
            task = self.store.create(
                {"kind": "verification", "archive_id": archive_id, "status": "STARTED"}
            )
            self.store.reserve_budget("backup", task, record["source"]["size"])
            probe = self.api.probe(record["cloud_path"])
            if not self._committed(
                probe, record["source"]["size"], record["server_file_id"]
            ):
                raise SafeError("CLOUD_VERSION_CHANGED")
            self._verify(archive_id, record, probe, task)
            self.store.update(
                task,
                {
                    "kind": "verification",
                    "archive_id": archive_id,
                    "status": "VERIFIED",
                    "completed_at": now(),
                },
            )
            return {
                "status": "VERIFIED",
                "archive_id": archive_id,
                "verified_bytes": record["source"]["size"],
                "source_deleted": False,
            }

    @bounded_operation
    def restore_archive(self, archive_id, root_alias, relative_path, mode="direct"):
        if not self.cfg.allow_restore:
            raise SafeError("RESTORE_DISABLED")
        target = self._root(root_alias, relative_path, writing=True)
        if mode not in {"direct", "relay"}:
            raise SafeError("INVALID_RESTORE_MODE")
        if mode == "relay" and target.kind != "ssh":
            raise SafeError("RELAY_REQUIRES_SSH_ROOT")
        with self.store.operation():
            record = self._archive(archive_id)
            if record.get("status") != "VERIFIED":
                raise SafeError("ARCHIVE_NOT_VERIFIED")
            probe = self.api.probe(record["cloud_path"])
            if not self._committed(
                probe, record["source"]["size"], record["server_file_id"]
            ):
                raise SafeError("CLOUD_VERSION_CHANGED")
            task_record = {
                "kind": "restore",
                "archive_id": archive_id,
                "root_alias": root_alias,
                "relative_path": relative_path,
                "status": "STARTED",
                "created_at": now(),
            }
            task = self.store.create(task_record)
            self.store.reserve_budget("restore", task, record["source"]["size"])
            job = {
                "action": "restore",
                "root_alias": root_alias,
                "relative_path": relative_path,
                "archive_id": archive_id,
                "operation_id": task,
                "cloud_path": record["cloud_path"],
                "size": record["source"]["size"],
                "server_file_id": record["server_file_id"],
                "link": self.api.download_link(record["cloud_path"]),
            }
            try:
                result = (
                    self.worker.relay(root_alias, job)
                    if mode == "relay"
                    else self.worker.run(root_alias, job)
                )
                task_record.update(
                    worker_status=result.get("status"), completed_at=now()
                )
                self.store.update(task, task_record)
                if (
                    result.get("status")
                    != "RESTORED_NO_CLOBBER_NEEDS_CONTROLLER_CONFIRMATION"
                ):
                    raise SafeError("RESTORE_STOPPED_NO_OVERWRITE")
                size = record["source"]["size"]
                fp = result.get("final_fingerprint")
                if (
                    result.get("expected_size") != size
                    or result.get("restored_size") != size
                    or not isinstance(fp, dict)
                    or fp.get("size") != size
                    or fp.get("nlink") != 1
                    or type(fp.get("mode")) is not int
                    or not stat.S_ISREG(fp["mode"])
                    or any(
                        type(fp.get(k)) is not int
                        for k in ("dev", "ino", "mtime_ns", "ctime_ns")
                    )
                ):
                    raise SafeError("RESTORE_RECEIPT_INVALID")
                if target.kind == "local":
                    from .paths import stat_source

                    actual = stat_source(
                        target.path.joinpath(*relative_path.split("/"))
                    )
                    if any(
                        actual[k] != fp.get(k)
                        for k in (
                            "dev",
                            "ino",
                            "size",
                            "mtime_ns",
                            "ctime_ns",
                            "mode",
                            "nlink",
                        )
                    ):
                        raise SafeError("RESTORE_TARGET_CHANGED")
                after = self.api.probe(record["cloud_path"])
                if not self._committed(
                    after, record["source"]["size"], record["server_file_id"]
                ):
                    raise SafeError("RESTORE_CLOUD_VERSION_CHANGED")
                task_record.update(
                    status="RESTORED", restored_size=record["source"]["size"]
                )
                self.store.update(task, task_record)
                return {
                    "status": "RESTORED",
                    "restore_id": task,
                    "archive_id": archive_id,
                    "root_alias": root_alias,
                    "relative_path": relative_path,
                    "size": record["source"]["size"],
                    "mode": mode,
                    "source_deleted": False,
                }
            except Exception as error:
                code = (
                    error.code
                    if isinstance(error, SafeError)
                    else "RESTORE_STOPPED_UNKNOWN_STATE"
                )
                task_record.update(status="STOPPED", error_code=code)
                self.store.update(task, task_record)
                raise SafeError(code) from None
