"""Bounded fixed-worker invocation; no caller-supplied command or source code."""

from __future__ import annotations
import json, os, pathlib, shlex, shutil, subprocess, sys, threading, time
from .errors import SafeError

MAX_OUTPUT = 65536


def clean_environment(cfg=None):
    # Do not forward API tokens, Session cookies, Python startup hooks or proxies.
    allowed = {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOME",
        "SSH_AUTH_SOCK",
        "LANG",
        "LC_ALL",
    }
    forbidden = (
        {x.upper() for x in (cfg.token_env, cfg.session_env, cfg.csrf_env)}
        if cfg is not None
        else set()
    )
    return {
        k: v
        for k, v in os.environ.items()
        if k.upper() in allowed and k.upper() not in forbidden
    }


class Capture:
    def __init__(self, stream, process):
        self.data = bytearray()
        self.overflow = False
        self.stream = stream
        self.process = process
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self):
        try:
            while True:
                chunk = self.stream.read(4096)
                if not chunk:
                    break
                if len(self.data) + len(chunk) > MAX_OUTPUT:
                    self.overflow = True
                    try:
                        self.process.kill()
                    except OSError:
                        pass
                    break
                self.data.extend(chunk)
        except OSError:
            pass
        finally:
            self.stream.close()

    def finish(self):
        self.thread.join(timeout=5)
        if self.thread.is_alive() or self.overflow:
            raise SafeError("WORKER_OUTPUT_LIMIT")
        return bytes(self.data)


def parse_receipt(raw):
    from .worker import strict_object

    try:
        return strict_object(raw)
    except SafeError:
        raise SafeError("INVALID_WORKER_RECEIPT") from None


class WorkerClient:
    def __init__(self, cfg, config_path):
        self.cfg = cfg
        self.config_path = str(pathlib.Path(config_path).resolve())
        self.deadline = None

    def remaining(self):
        return (
            self.deadline.remaining()
            if self.deadline is not None
            else self.cfg.operation_timeout_s
        )

    def local_args(self, mode=None):
        args = [
            sys.executable,
            "-I",
            str(pathlib.Path(__file__).with_name("worker_entry.py")),
            "--config",
            self.config_path,
        ]
        if mode:
            args.append(mode)
        return args

    def args(self, root, mode=None):
        if root.kind == "local":
            return self.local_args(mode)
        executable = shutil.which("ssh")
        if not executable:
            raise SafeError("SSH_UNAVAILABLE")
        fixed = [
            root.remote_python,
            "-I",
            "-m",
            "seafile_coldstore.worker",
            "--config",
            root.remote_config,
        ]
        if mode:
            fixed.append(mode)
        # Every shell word comes from validated, operator-owned configuration.
        command = " ".join(shlex.quote(x) for x in fixed)
        options = [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "StrictHostKeyChecking=yes",
            "ConnectTimeout=10",
            "ConnectionAttempts=1",
            "ServerAliveInterval=15",
            "ServerAliveCountMax=2",
            "ForwardAgent=no",
            "ForwardX11=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ControlMaster=no",
            "ControlPath=none",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
        ]
        args = [executable, "-T"]
        for option in options:
            args.extend(["-o", option])
        return args + [root.ssh_target, command]

    def run(self, root_alias, job):
        root = self.cfg.roots[root_alias]
        wire = dict(
            job, root_alias=root.remote_root_alias if root.kind == "ssh" else root_alias
        )
        raw = json.dumps(wire, ensure_ascii=True).encode()
        if len(raw) > 65536:
            raise SafeError("INPUT_TOO_LARGE")
        process = subprocess.Popen(
            self.args(root),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_environment(self.cfg),
        )
        out = Capture(process.stdout, process)
        err = Capture(process.stderr, process)

        def send():
            try:
                process.stdin.write(raw)
                process.stdin.close()
            except (BrokenPipeError, OSError):
                pass

        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        try:
            process.wait(timeout=self.remaining())
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise SafeError("WORKER_DEADLINE_UNKNOWN_STATE") from None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        sender.join(timeout=2)
        stdout = out.finish()
        err.finish()  # Never surface SSH stderr or raw errors.
        result = parse_receipt(stdout)
        if not isinstance(result.get("status"), str):
            raise SafeError("INVALID_WORKER_RECEIPT")
        return result

    def relay(self, root_alias, job):
        root = self.cfg.roots[root_alias]
        if root.kind != "ssh":
            raise SafeError("RELAY_REQUIRES_SSH_ROOT")
        sender = subprocess.Popen(
            self.local_args("--send-relay"),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_environment(self.cfg),
        )
        receiver = None
        try:
            receiver = subprocess.Popen(
                self.args(root, "--receive-relay"),
                stdin=sender.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=clean_environment(self.cfg),
            )
            sender.stdout.close()
            sender_errors = Capture(sender.stderr, sender)
            receiver_out = Capture(receiver.stdout, receiver)
            receiver_errors = Capture(receiver.stderr, receiver)
            raw = json.dumps(
                dict(job, action="send_relay", root_alias=root_alias), ensure_ascii=True
            ).encode()

            def feed():
                try:
                    sender.stdin.write(raw)
                    sender.stdin.close()
                except (BrokenPipeError, OSError):
                    pass

            writer = threading.Thread(target=feed, daemon=True)
            writer.start()
            deadline = time.monotonic() + self.remaining()
            while sender.poll() is None or receiver.poll() is None:
                if time.monotonic() >= deadline:
                    raise SafeError("RELAY_DEADLINE_UNKNOWN_STATE")
                time.sleep(0.02)
            writer.join(timeout=2)
            send_receipt = parse_receipt(sender_errors.finish())
            recv_receipt = parse_receipt(receiver_out.finish())
            receiver_errors.finish()
            if (
                sender.returncode != 0
                or receiver.returncode != 0
                or send_receipt.get("status") != "RELAY_SENT"
            ):
                return {
                    "status": "RELAY_INCOMPLETE",
                    "receiver_status": recv_receipt.get("status", "UNKNOWN"),
                }
            return recv_receipt
        finally:
            for process in (sender, receiver):
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait()
