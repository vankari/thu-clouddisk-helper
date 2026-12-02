"""Streaming short-link worker. Credentials and source deletion are not supported.

Read one JSON job from stdin, write one credential-free JSON receipt to stdout.
Only the local controller authenticates, obtains links, and probes cloud metadata.
"""

from __future__ import annotations

import http.client
import os
from pathlib import PurePosixPath
import re
import secrets
import time
import urllib.parse
import uuid
from typing import Any

CHUNK = 1024 * 1024
USER_AGENT = "SeafileColdstore/0.1 (operator-authorized client)"
MAX_INPUT = 2 * 1024 * 1024
MAX_REPLY = 1024 * 1024
IDENTITY_FIELDS = ("dev", "ino", "size", "mtime_ns", "ctime_ns", "mode", "nlink")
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


class TransferFailure(Exception):
    def __init__(self, code: str, message: str, **evidence: Any):
        super().__init__(message)
        self.code, self.message, self.evidence = code, message, evidence


class ControllerAuthExpired(Exception):
    """A local API adapter may raise this; never include credentials in its text."""


def fingerprint(s: os.stat_result) -> dict[str, int]:
    return dict(
        dev=s.st_dev,
        ino=s.st_ino,
        size=s.st_size,
        mtime_ns=s.st_mtime_ns,
        ctime_ns=s.st_ctime_ns,
        mode=s.st_mode,
        nlink=s.st_nlink,
    )


def reject_secret_fields(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in SECRET_KEYS:
                raise TransferFailure(
                    "INVALID_JOB",
                    "Worker accepts short links, never account credentials or session cookies.",
                )
            reject_secret_fields(item)
    elif isinstance(value, list):
        for item in value:
            reject_secret_fields(item)


class StableSource:
    def __init__(self, spec):
        raise TransferFailure(
            "FIXED_WORKER_REQUIRED", "Use the policy-bound installed worker."
        )


from .network import Origin


def quote_part(value: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise TransferFailure(
            "INVALID_JOB", "Multipart names contain control characters."
        )
    return value.replace("\\", "\\\\").replace('"', '\\"')


def multipart_parts(
    fields: dict[str, Any], filename: str, file_field: str = "file"
) -> tuple[bytes, bytes, str]:
    if not filename or filename in (".", "..") or "/" in filename or "\\" in filename:
        raise TransferFailure(
            "INVALID_JOB", "Multipart filename must be one leaf name."
        )
    boundary = "codex-stream-" + secrets.token_hex(24)
    blocks = []
    for key, value in fields.items():
        if str(key).lower() in SECRET_KEYS:
            raise TransferFailure(
                "INVALID_JOB", "Credentials cannot be multipart fields."
            )
        blocks.append(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{quote_part(str(key))}"\r\n\r\n{str(value)}\r\n'
            ).encode("utf-8")
        )
    blocks.append(
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{quote_part(file_field)}"; filename="{quote_part(filename)}"\r\nContent-Type: application/octet-stream\r\n\r\n'
        ).encode("utf-8")
    )
    return b"".join(blocks), f"\r\n--{boundary}--\r\n".encode("ascii"), boundary


def validate_cloud(cloud: dict[str, Any]) -> dict[str, Any]:
    try:
        repo = str(uuid.UUID(str(cloud["repo_id"])))
        path = str(cloud["file_path"])
        parts = PurePosixPath(path)
        if (
            not path.startswith("/")
            or ".." in parts.parts
            or "\\" in path
            or any(ord(c) < 32 for c in path)
            or path.endswith("/")
        ):
            raise ValueError()
    except (KeyError, ValueError, TypeError):
        raise TransferFailure(
            "INVALID_JOB",
            "Cloud destination requires a repository UUID and exact absolute file path.",
        ) from None
    file_id = cloud.get("server_file_id")
    if file_id is not None and not re.fullmatch(
        r"[A-Za-z0-9_.:-]{1,256}", str(file_id)
    ):
        raise TransferFailure("INVALID_JOB", "Invalid server file ID.")
    return dict(
        repo_id=repo,
        file_path=path,
        server_file_id=str(file_id) if file_id is not None else None,
    )


def status_gate(response: http.client.HTTPResponse, *, uploading: bool) -> None:
    if response.status in (401, 403):
        raise TransferFailure(
            "LINK_EXPIRED",
            "Short link expired; local controller must obtain a fresh link.",
            http_status=response.status,
        )
    if 300 <= response.status < 400:
        # Never follow redirects, even when they appear to be an SSO page.
        raise TransferFailure(
            "LINK_EXPIRED",
            "Redirect was not followed; local controller must inspect authentication and refresh the link.",
            http_status=response.status,
        )
    if "text/html" in (response.getheader("Content-Type") or "").lower():
        raise TransferFailure(
            "LINK_EXPIRED",
            "HTML response is not accepted as file-transfer evidence.",
            http_status=response.status,
        )
    if response.status >= 400:
        raise TransferFailure(
            "UPLOAD_REJECTED" if uploading else "DOWNLOAD_REJECTED",
            "Server rejected the transfer request.",
            http_status=response.status,
        )


def safe_etag(response: http.client.HTTPResponse) -> str | None:
    value = response.getheader("ETag")
    # ETag is optional evidence, never an excuse to log arbitrary response text.
    return (
        value
        if value is not None and re.fullmatch(r'(?:W/)?"[A-Za-z0-9_.:-]{1,256}"', value)
        else None
    )


class ShortLinkWorker:
    def __init__(self, job: dict[str, Any], *, _test_loopback: bool = False):
        reject_secret_fields(job)
        self.job = job
        self.origin = Origin.parse(job["allowed_origin"], test_loopback=_test_loopback)
        self.url = str(job["link"])
        if Origin.parse(self.url, test_loopback=_test_loopback) != self.origin:
            raise TransferFailure(
                "UNSAFE_ENDPOINT", "Short link is outside the allowed HTTPS origin."
            )
        self.cloud = validate_cloud(job["cloud"])
        self.source = StableSource(job["source"])
        self.timeout = float(job.get("timeout_seconds", 60))
        if not 1 <= self.timeout <= 300:
            self.source.close()
            raise TransferFailure(
                "INVALID_JOB", "Timeout must be between 1 and 300 seconds."
            )
        p = urllib.parse.urlsplit(self.url)
        self.target = (p.path or "/") + (("?" + p.query) if p.query else "")
        self.receipt = dict(
            schema_version=1,
            action=job["action"],
            cloud=self.cloud,
            expected_size=self.source.expected_size,
            source_path=self.source.path,
            source_fingerprint=self.source.initial,
            hash_operations=0,
            source_delete_operations=0,
            events=[],
            verified_offset=0,
            started_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

    def checkpoint(self, offset: int, etag: str | None = None) -> dict[str, Any]:
        result = dict(
            offset=offset,
            expected_size=self.source.expected_size,
            server_file_id=self.cloud.get("server_file_id"),
            source_fingerprint=self.source.initial,
        )
        if etag is not None:
            result["etag"] = etag
        return result

    def upload(self) -> dict[str, Any]:
        fields = self.job.get("form_fields") or {}
        if not isinstance(fields, dict):
            raise TransferFailure("INVALID_JOB", "form_fields must be an object.")
        if str(fields.get("replace", "0")) not in ("0", "false", "False"):
            raise TransferFailure(
                "INVALID_JOB", "Worker does not overwrite existing cloud files."
            )
        filename = (
            self.job.get("filename") or PurePosixPath(self.cloud["file_path"]).name
        )
        if filename != PurePosixPath(self.cloud["file_path"]).name:
            raise TransferFailure(
                "INVALID_JOB",
                "Upload filename does not match the declared cloud destination.",
            )
        prefix, suffix, boundary = multipart_parts(
            fields, filename, str(self.job.get("file_field", "file"))
        )
        content_length = len(prefix) + self.source.expected_size + len(suffix)
        conn = self.origin.connect(self.timeout)
        self.receipt.update(
            content_length=content_length,
            file_bytes_sent=0,
            commit_state="UNKNOWN",
            must_probe_before_upload_retry=True,
        )
        try:
            self.source.seek(0)
            conn.putrequest("POST", self.target, skip_accept_encoding=True)
            conn.putheader("Content-Type", "multipart/form-data; boundary=" + boundary)
            conn.putheader("Content-Length", str(content_length))
            conn.putheader("Connection", "close")
            conn.putheader("User-Agent", USER_AGENT)
            conn.endheaders()
            conn.send(prefix)
            remaining = self.source.expected_size
            while remaining:
                chunk = self.source.read(min(CHUNK, remaining))
                if not chunk:
                    raise TransferFailure(
                        "SOURCE_CHANGED", "Source ended before its expected size."
                    )
                conn.send(chunk)
                remaining -= len(chunk)
                self.receipt["file_bytes_sent"] += len(chunk)
            if self.source.read(1):
                raise TransferFailure(
                    "SOURCE_CHANGED", "Source exceeds its expected size."
                )
            conn.send(suffix)
            response = conn.getresponse()
            status_gate(response, uploading=True)
            if not 200 <= response.status < 300:
                raise TransferFailure(
                    "UPLOAD_REJECTED",
                    "Unexpected upload response.",
                    http_status=response.status,
                )
            # Response bodies can contain capability URLs. Never return or log them.
            body = response.read(MAX_REPLY + 1)
            if len(body) > MAX_REPLY:
                raise TransferFailure(
                    "UNKNOWN_COMMIT", "Upload reply exceeded the bounded reply size."
                )
            self.source.check()
            self.receipt.update(
                status="UPLOAD_RESPONSE_OK_NEEDS_PROBE",
                http_status=response.status,
                response_bytes=len(body),
                next_step="LOCAL_QUERY_FILE_DETAIL_THEN_VERIFY",
            )
        except TransferFailure:
            raise
        except (OSError, http.client.HTTPException):
            raise TransferFailure(
                "UNKNOWN_COMMIT",
                "Upload connection ended without sufficient commit evidence; query cloud file detail before any new POST.",
            ) from None
        finally:
            conn.close()
        return self.receipt

    def _resume_offset(self) -> tuple[int, str | None]:
        resume = self.job.get("resume")
        if not resume:
            return 0, None
        try:
            offset = int(resume["offset"])
            if (
                not 0 <= offset <= self.source.expected_size
                or int(resume["expected_size"]) != self.source.expected_size
            ):
                raise ValueError()
        except (KeyError, ValueError, TypeError):
            raise TransferFailure(
                "INVALID_JOB", "Invalid verification checkpoint."
            ) from None
        if resume.get("source_fingerprint") != self.source.initial:
            raise TransferFailure(
                "SOURCE_CHANGED",
                "Verification checkpoint belongs to a different source identity.",
            )
        if resume.get("server_file_id") != self.cloud.get("server_file_id"):
            self.receipt["events"].append(
                dict(
                    reason="OBJECT_VERSION_CHANGED_RESTART_FROM_ZERO",
                    discarded_offset=offset,
                )
            )
            return 0, None
        if not self.job.get("controller_version_confirmed", False):
            self.receipt["events"].append(
                dict(
                    reason="OBJECT_VERSION_UNCONFIRMED_RESTART_FROM_ZERO",
                    discarded_offset=offset,
                )
            )
            return 0, None
        return offset, resume.get("etag")

    def _start_get(self, offset: int):
        conn = self.origin.connect(self.timeout)
        headers = {
            "Accept-Encoding": "identity",
            "Connection": "close",
            "User-Agent": USER_AGENT,
        }
        if offset:
            headers["Range"] = f"bytes={offset}-"
        conn.request("GET", self.target, headers=headers)
        return conn, conn.getresponse()

    def verify(self) -> dict[str, Any]:
        if not self.cloud.get("server_file_id"):
            raise TransferFailure(
                "INVALID_JOB",
                "Verification requires a controller-observed committed server file ID.",
            )
        if int(self.job.get("committed_size", -1)) != self.source.expected_size:
            raise TransferFailure(
                "SIZE_MISMATCH",
                "Controller cloud size does not match expected source size.",
            )
        offset, previous_etag = self._resume_offset()
        # An EOF checkpoint is not itself a fresh cloud verification. Recheck from zero.
        if offset == self.source.expected_size and offset:
            self.receipt["events"].append(
                dict(reason="EOF_CHECKPOINT_RECHECK_FROM_ZERO", discarded_offset=offset)
            )
            offset, previous_etag = 0, None
        self.receipt["verified_offset"] = offset
        self.receipt["resume"] = self.checkpoint(offset, previous_etag)
        conn = response = None
        etag = None
        try:
            conn, response = self._start_get(offset)
            status_gate(response, uploading=False)
            if response.getheader("Content-Encoding", "identity").lower() not in (
                "identity",
                "",
            ):
                raise TransferFailure(
                    "BAD_DOWNLOAD_RESPONSE",
                    "Encoded response cannot be compared as original file bytes.",
                )
            etag = safe_etag(response)
            if offset:
                cr = response.getheader("Content-Range") or ""
                match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", cr)
                range_ok = (
                    response.status == 206
                    and match is not None
                    and int(match[1]) == offset
                    and int(match[2]) == self.source.expected_size - 1
                    and int(match[3]) == self.source.expected_size
                    and (previous_etag is None or etag == previous_etag)
                )
                if response.status == 200:
                    self.receipt["events"].append(
                        dict(
                            reason="RANGE_IGNORED_FULL_RESPONSE_RESTART_FROM_ZERO",
                            discarded_offset=offset,
                        )
                    )
                    offset = 0  # Reuse this already-started full response; do not request it twice.
                    self.receipt["verified_offset"] = 0
                    self.receipt["resume"] = self.checkpoint(0, etag)
                elif not range_ok:
                    self.receipt["events"].append(
                        dict(
                            reason="RANGE_OR_VERSION_MISMATCH_RESTART_FROM_ZERO",
                            discarded_offset=offset,
                        )
                    )
                    response.close()
                    conn.close()
                    offset, previous_etag = 0, None
                    self.receipt["verified_offset"] = 0
                    self.receipt["resume"] = self.checkpoint(0)
                    conn, response = self._start_get(0)
                    status_gate(response, uploading=False)
                    etag = safe_etag(response)
                else:
                    self.receipt["events"].append(
                        dict(
                            reason="RANGE_RESUMED",
                            offset=offset,
                            total=self.source.expected_size,
                        )
                    )
            if offset == 0 and response.status != 200:
                raise TransferFailure(
                    "BAD_DOWNLOAD_RESPONSE",
                    "Full verification requires HTTP 200.",
                    http_status=response.status,
                )
            if offset and response.status != 206:
                raise TransferFailure(
                    "BAD_DOWNLOAD_RESPONSE",
                    "Resumed verification requires HTTP 206.",
                    http_status=response.status,
                )
            if response.getheader("Content-Encoding", "identity").lower() not in (
                "identity",
                "",
            ):
                raise TransferFailure(
                    "BAD_DOWNLOAD_RESPONSE",
                    "Encoded response cannot be compared as file bytes.",
                )
            content_length = response.getheader("Content-Length")
            if content_length is not None:
                try:
                    valid_length = (
                        int(content_length) == self.source.expected_size - offset
                    )
                except ValueError:
                    valid_length = False
                if not valid_length:
                    raise TransferFailure(
                        "SIZE_MISMATCH",
                        "HTTP Content-Length does not match the expected response bytes.",
                    )
            self.receipt["verified_from_offset"] = offset
            self.receipt["verified_offset"] = offset
            self.source.seek(offset)
            while offset < self.source.expected_size:
                count = min(CHUNK, self.source.expected_size - offset)
                chunk = response.read(count)
                if not chunk:
                    raise TransferFailure(
                        "VERIFY_INTERRUPTED", "Download ended before the expected size."
                    )
                local = self.source.read(len(chunk))
                if len(local) != len(chunk) or local != chunk:
                    raise TransferFailure(
                        "BYTE_MISMATCH",
                        "Cloud bytes differ from the same source file.",
                        mismatch_at_or_after=offset,
                    )
                offset += len(chunk)
                self.receipt["verified_offset"] = offset
                self.receipt["resume"] = self.checkpoint(offset, etag)
            if response.read(1):
                raise TransferFailure(
                    "LONG_READ", "Download body exceeds the expected file size."
                )
            if self.source.read(1):
                raise TransferFailure(
                    "SOURCE_CHANGED", "Source exceeds its expected size."
                )
            self.source.check()
            self.receipt.update(
                status="BYTE_COMPARE_PASS_NEEDS_FINAL_OBJECT_PROBE",
                comparison="FULL_FILE_BYTES_EQUAL",
                resume=self.checkpoint(offset, etag),
                next_step="LOCAL_RECHECK_SAME_SERVER_FILE_ID_AND_SIZE",
            )
        except TransferFailure:
            raise
        except (OSError, http.client.HTTPException):
            self.receipt["resume"] = self.checkpoint(
                self.receipt["verified_offset"],
                etag if etag is not None else previous_etag,
            )
            raise TransferFailure(
                "VERIFY_INTERRUPTED",
                "Download connection interrupted; query current object version before resuming.",
            ) from None
        finally:
            if response is not None:
                response.close()
            if conn is not None:
                conn.close()
        return self.receipt


def run_job(job: dict[str, Any], *, _test_loopback: bool = False) -> dict[str, Any]:
    worker = None
    try:
        if job.get("action") not in ("upload", "verify"):
            raise TransferFailure(
                "INVALID_JOB",
                "Only upload and verify actions are supported; no source removal action exists.",
            )
        worker = ShortLinkWorker(job, _test_loopback=_test_loopback)
        result = worker.upload() if job["action"] == "upload" else worker.verify()
    except TransferFailure as exc:
        result = (
            worker.receipt
            if worker is not None
            else dict(schema_version=1, source_delete_operations=0, hash_operations=0)
        )
        result.update(status=exc.code, message=exc.message, **exc.evidence)
        if worker is not None and job.get("action") == "verify":
            result.setdefault(
                "resume", worker.checkpoint(result.get("verified_offset", 0))
            )
        if job.get("action") == "upload" and worker is not None:
            result.update(commit_state="UNKNOWN", must_probe_before_upload_retry=True)
    except Exception as exc:
        # Standard-library exception messages can contain request URLs. Do not echo them.
        result = (
            worker.receipt
            if worker is not None
            else dict(schema_version=1, source_delete_operations=0, hash_operations=0)
        )
        result.update(
            status="INTERNAL_ERROR",
            message="Worker stopped; source retained.",
            exception_type=type(exc).__name__,
        )
    finally:
        if worker is not None:
            worker.source.close()
    result["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return result
