"""Seafile session/token adapter; credentials never leave the local API process."""

from __future__ import annotations

import functools
import os
import re
import secrets
from urllib.parse import urlencode, urlsplit, parse_qsl, urlunsplit

from .config import cloud_path, strict_json
from .errors import SafeError
from . import network


def _operation(method):
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        prior = self._deadline
        if prior is None:
            self._deadline = network.Deadline(self.cfg.operation_timeout_s)
        try:
            return method(self, *args, **kwargs)
        finally:
            self._deadline = prior

    return wrapper


class SeafileAPI:
    def __init__(self, cfg):
        self.cfg = cfg
        self.origin = network.Origin.parse(
            cfg.origin, allow_private_network=cfg.allow_private_network
        )
        self._deadline = None
        self._token = os.environ.get(cfg.token_env)
        self._session = os.environ.get(cfg.session_env)
        self._csrf = os.environ.get(cfg.csrf_env)
        for value in (self._token, self._session, self._csrf):
            if value is not None and (
                not value
                or len(value) > 4096
                or not re.fullmatch(r"[A-Za-z0-9_./+=:-]+", value)
            ):
                raise SafeError("INVALID_CREDENTIAL_VALUE")
        if not self._token and not self._session:
            raise SafeError("AUTHENTICATION_REQUIRED")

    def _path(self, value, *, directory=False):
        value = cloud_path(value, nonroot=True)
        prefix = self.cfg.cloud_prefix
        if value != prefix and not value.startswith(prefix + "/"):
            raise SafeError("CLOUD_SCOPE_REJECTED")
        if not directory and value == prefix:
            raise SafeError("CLOUD_FILE_REQUIRED")
        return value

    def _request(self, method, endpoint, *, params=None, data=None):
        headers = {
            "Accept": "application/json",
            "Origin": self.cfg.origin,
            "Referer": self.cfg.origin + "/",
        }
        if self._token:
            headers["Authorization"] = "Token " + self._token
        else:
            cookies = ["sessionid=" + self._session]
            if self._csrf:
                cookies.extend(["csrftoken=" + self._csrf, "sfcsrftoken=" + self._csrf])
            headers["Cookie"] = "; ".join(cookies)
            if method != "GET":
                if not self._csrf:
                    raise SafeError("CSRF_TOKEN_REQUIRED")
                headers["X-CSRFToken"] = self._csrf
        target = endpoint + ("?" + urlencode(params) if params else "")
        body = None
        if data is not None:
            body = urlencode(data).encode("ascii")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        response = network.request(
            self.origin,
            method,
            target,
            headers=headers,
            body=body,
            deadline=self._deadline,
        )
        if response.status in (401, 403):
            raise SafeError("AUTHENTICATION_OR_PERMISSION_REQUIRED")
        if response.status == 404:
            raise SafeError("API_OBJECT_NOT_FOUND")
        if not 200 <= response.status < 300:
            raise SafeError("SEAFILE_API_REJECTED")
        if "html" in response.headers.get("content-type", "").lower():
            raise SafeError("API_HTML_REJECTED")
        result = strict_json(response.body)
        return result

    def _directory(self, value):
        result = self._request(
            "GET", "/api2/repos/" + self.cfg.repo_id + "/dir/", params={"p": value}
        )
        if (
            not isinstance(result, list)
            or len(result) > 10000
            or any(not isinstance(x, dict) for x in result)
        ):
            raise SafeError("INVALID_DIRECTORY_RESPONSE")
        return result

    @_operation
    def probe(self, path):
        path = self._path(path)
        parent, name = path.rsplit("/", 1)
        entries = self._directory(parent)
        hits = [x for x in entries if x.get("name") == name]
        if not hits:
            return dict(exists=False, authoritative_absence=True)
        if len(hits) != 1 or hits[0].get("type") != "file":
            raise SafeError("CLOUD_OBJECT_CONFLICT")
        row = hits[0]
        file_id = row.get("id") or row.get("file_id")
        if not file_id:
            detail = self._request(
                "GET",
                "/api2/repos/" + self.cfg.repo_id + "/file/detail/",
                params={"p": path},
            )
            if not isinstance(detail, dict):
                raise SafeError("INVALID_FILE_DETAIL")
            file_id = detail.get("id") or detail.get("file_id")
        if not isinstance(file_id, str) or not re.fullmatch(
            r"[A-Za-z0-9_.:-]{1,256}", file_id
        ):
            raise SafeError("INVALID_CLOUD_FILE_ID")
        size = row.get("size")
        if type(size) is not int or size < 0:
            raise SafeError("INVALID_CLOUD_FILE_SIZE")
        return dict(exists=True, committed=True, size=size, server_file_id=file_id)

    @_operation
    def ensure_directory(self, path):
        if not self.cfg.allow_backup:
            raise SafeError("BACKUP_DISABLED")
        path = self._path(path, directory=True)
        start = self.cfg.cloud_prefix
        targets = [start]
        remainder = path[len(start) :].strip("/")
        if remainder:
            for item in remainder.split("/"):
                start += "/" + item
                targets.append(start)
        for current in targets:
            parent, name = current.rsplit("/", 1)
            parent = parent or "/"
            entries = self._directory(parent)
            matches = [x for x in entries if x.get("name") == name]
            if matches:
                if len(matches) != 1 or matches[0].get("type") != "dir":
                    raise SafeError("CLOUD_DIRECTORY_CONFLICT")
                continue
            self._request(
                "POST",
                "/api2/repos/" + self.cfg.repo_id + "/dir/",
                params={"p": current},
                data={"operation": "mkdir"},
            )
            check = [x for x in self._directory(parent) if x.get("name") == name]
            if len(check) != 1 or check[0].get("type") != "dir":
                raise SafeError("DIRECTORY_CREATION_UNCONFIRMED")
        return dict(exists=True, cloud_path=path, type="dir")

    @_operation
    def upload_link(self, parent):
        if not self.cfg.allow_backup:
            raise SafeError("BACKUP_DISABLED")
        parent = self._path(parent, directory=True)
        link = self._request(
            "GET",
            "/api2/repos/" + self.cfg.repo_id + "/upload-link/",
            params={"p": parent, "from": "api"},
        )
        network.validate_link(link, self.cfg, "upload")
        p = urlsplit(link)
        query = [
            (k, v)
            for k, v in parse_qsl(p.query, keep_blank_values=True)
            if k != "ret-json"
        ]
        query.append(("ret-json", "1"))
        return urlunsplit((p.scheme, p.netloc, p.path, urlencode(query), ""))

    @_operation
    def download_link(self, path):
        if not (self.cfg.allow_backup or self.cfg.allow_restore):
            raise SafeError("FILE_TRANSFER_DISABLED")
        path = self._path(path)
        link = self._request(
            "GET",
            "/api2/repos/" + self.cfg.repo_id + "/file/",
            params={"p": path, "reuse": "1"},
        )
        network.validate_link(link, self.cfg, "download")
        return link

    def _read_metadata(self, path, expected, data):
        link = self.download_link(path)
        p = urlsplit(link)
        response = network.request(
            self.origin,
            "GET",
            p.path + ("?" + p.query if p.query else ""),
            max_bytes=network.MAX_METADATA_BYTES,
            deadline=self._deadline,
        )
        if (
            response.status != 200
            or "html" in response.headers.get("content-type", "").lower()
            or response.body != data
        ):
            raise SafeError("METADATA_READBACK_FAILED")
        final = self.probe(path)
        if final != expected:
            raise SafeError("METADATA_VERSION_CHANGED")
        return final

    @_operation
    def upload_metadata(self, path, data):
        if not self.cfg.allow_backup:
            raise SafeError("BACKUP_DISABLED")
        path = self._path(path)
        if not isinstance(data, bytes) or len(data) > network.MAX_METADATA_BYTES:
            raise SafeError("METADATA_LIMIT_EXCEEDED")
        before = self.probe(path)
        if before.get("exists"):
            if before["size"] != len(data):
                raise SafeError("CLOUD_METADATA_CONFLICT")
            return self._read_metadata(path, before, data)
        if before.get("authoritative_absence") is not True:
            raise SafeError("AUTHORITATIVE_ABSENCE_REQUIRED")
        parent, name = path.rsplit("/", 1)
        link = self.upload_link(parent)
        boundary = "coldstore-" + secrets.token_hex(24)
        if any(ord(c) < 32 or ord(c) == 127 for c in name):
            raise SafeError("INVALID_METADATA_FILENAME")
        escaped = name.replace("\\", "\\\\").replace('"', '\\"')
        prefix = (
            "--"
            + boundary
            + '\r\nContent-Disposition: form-data; name="parent_dir"\r\n\r\n'
            + parent
            + "\r\n--"
            + boundary
            + '\r\nContent-Disposition: form-data; name="replace"\r\n\r\n0\r\n--'
            + boundary
            + '\r\nContent-Disposition: form-data; name="file"; filename="'
            + escaped
            + '"\r\nContent-Type: application/octet-stream\r\n\r\n'
        ).encode("utf-8")
        payload = prefix + data + ("\r\n--" + boundary + "--\r\n").encode("ascii")
        p = urlsplit(link)
        # Short capability only: the data request has no API token/cookie.
        failure = None
        try:
            response = network.request(
                self.origin,
                "POST",
                p.path + ("?" + p.query if p.query else ""),
                headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
                body=payload,
                deadline=self._deadline,
            )
            if not 200 <= response.status < 300:
                failure = "METADATA_UPLOAD_REJECTED"
        except SafeError:
            failure = "METADATA_UPLOAD_UNKNOWN_COMMIT"
        # Reconcile after every POST, including an unknown connection outcome.
        after = self.probe(path)
        if not after.get("exists") or after.get("size") != len(data):
            raise SafeError(failure or "METADATA_UPLOAD_UNCONFIRMED")
        return self._read_metadata(path, after, data)

    def status(self):
        return dict(
            origin=self.cfg.origin,
            repo_id=self.cfg.repo_id,
            cloud_prefix=self.cfg.cloud_prefix,
            authentication_configured=bool(self._token or self._session),
            authentication_mode="token" if self._token else "session",
            credentials_persisted=False,
        )
