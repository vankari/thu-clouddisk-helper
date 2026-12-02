"""Real local process tests; no cloud/SSH, research files or credentials."""

import asyncio, json, os, pathlib, subprocess, sys, tempfile, unittest
from unittest.mock import patch

BASE = pathlib.Path(__file__).resolve().parents[1]


def fixture(directory):
    base = pathlib.Path(directory).resolve()
    (base / "input").mkdir()
    (base / "output").mkdir()
    (base / "input" / "data.bin").write_bytes(b"synthetic-data")
    path = base / "policy.json"
    path.write_text(
        json.dumps(
            {
                "origin": "https://seafile.example.org",
                "repo_id": "00000000-0000-0000-0000-000000000001",
                "cloud_prefix": "/cold",
                "state_dir": str(base / "state"),
                "roots": {
                    "input": {
                        "kind": "local",
                        "path": str(base / "input"),
                        "read": True,
                    },
                    "restored": {
                        "kind": "local",
                        "path": str(base / "output"),
                        "write": True,
                    },
                },
                "min_free_bytes": 0,
            }
        ),
        encoding="utf-8",
    )
    return path


class CLIAndMCPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = fixture(self.temp.name)
        self.env = dict(
            os.environ, PYTHONPATH=str(BASE / "src"), PYTHONDONTWRITEBYTECODE="1"
        )
        for name in ("SEAFILE_API_TOKEN", "SEAFILE_SESSION_ID", "SEAFILE_CSRF_TOKEN"):
            self.env.pop(name, None)

    def tearDown(self):
        self.temp.cleanup()

    def cli(self, *args):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "seafile_coldstore.cli",
                "--config",
                str(self.path),
                *args,
            ],
            env=self.env,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(result.stderr, b"")
        return result.returncode, json.loads(result.stdout)

    def test_cli_status_and_isolated_worker_inspect_and_plan(self):
        rc, data = self.cli("status")
        self.assertEqual(rc, 0)
        self.assertFalse(data["network_listener"])
        rc, data = self.cli("inspect", "input", "data.bin")
        self.assertEqual(rc, 0)
        self.assertEqual(data["size"], 14)
        rc, data = self.cli("plan", "input", "data.bin")
        self.assertEqual(rc, 0)
        self.assertEqual(data["status"], "PLANNED")
        rc, status = self.cli("archive-status", data["archive_id"])
        self.assertEqual(rc, 0)
        self.assertFalse(status["source_deleted"])
        rc, error = self.cli("backup", data["archive_id"])
        self.assertEqual(rc, 2)
        self.assertEqual(error["code"], "BACKUP_DISABLED")

    def test_cli_path_attack_returns_fixed_error(self):
        rc, data = self.cli("inspect", "input", "../FAKE_SECRET")
        self.assertEqual(rc, 2)
        self.assertNotIn("FAKE_SECRET", json.dumps(data))

    def test_mcp_discovery_and_tool_calls_with_official_client(self):
        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except ImportError:
            self.skipTest("optional MCP extra not installed")

        async def exercise():
            parameters = StdioServerParameters(
                command=sys.executable,
                args=[
                    "-B",
                    "-m",
                    "seafile_coldstore.mcp_server",
                    "--config",
                    str(self.path),
                ],
                env=self.env,
            )
            async with stdio_client(parameters) as (read, write):
                async with ClientSession(read, write) as session:
                    initialized = await session.initialize()
                    self.assertEqual(initialized.serverInfo.name, "seafile-coldstore")
                    tools = await session.list_tools()
                    names = {x.name for x in tools.tools}
                    self.assertEqual(len(names), 7)
                    self.assertFalse(any("delete" in x or "exec" in x for x in names))
                    status = await session.call_tool("storage_status", {})
                    self.assertFalse(status.isError)
                    self.assertFalse(
                        json.loads(status.content[0].text)["network_listener"]
                    )
                    inspected = await session.call_tool(
                        "inspect_file",
                        {"root_alias": "input", "relative_path": "data.bin"},
                    )
                    self.assertFalse(inspected.isError)
                    self.assertEqual(json.loads(inspected.content[0].text)["size"], 14)
                    error = await session.call_tool(
                        "storage_status", {"password": "FAKE_SECRET_NEVER_ECHO"}
                    )
                    self.assertTrue(error.isError)
                    self.assertNotIn("FAKE_SECRET_NEVER_ECHO", str(error))
                    unknown = await session.call_tool(
                        "run_shell", {"command": "FAKE_COMMAND"}
                    )
                    self.assertTrue(unknown.isError)
                    self.assertNotIn("FAKE_COMMAND", str(unknown))

        asyncio.run(asyncio.wait_for(exercise(), timeout=25))

    def test_mcp_oversized_input_exits_without_echo(self):
        try:
            __import__("mcp")
        except ImportError:
            self.skipTest("optional MCP extra not installed")
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "seafile_coldstore.mcp_server",
                "--config",
                str(self.path),
            ],
            input=b"X" * 65538 + b"\n",
            env=self.env,
            capture_output=True,
            timeout=15,
        )
        self.assertNotIn(b"XXXX", result.stdout + result.stderr)

    def test_worker_environment_strips_all_configured_secret_names(self):
        import dataclasses
        from seafile_coldstore.config import load_config
        from seafile_coldstore.transport import clean_environment

        cfg = dataclasses.replace(load_config(self.path), token_env="LANG")
        with patch.dict(
            os.environ, {"LANG": "FAKE_SECRET", "SEAFILE_API_TOKEN": "ANOTHER_FAKE"}
        ):
            result = clean_environment(cfg)
        self.assertNotIn("LANG", result)
        self.assertNotIn("SEAFILE_API_TOKEN", result)

    def test_worker_rejects_untrusted_resume_before_file_creation(self):
        from seafile_coldstore.worker import validate_job
        from seafile_coldstore.config import load_config
        from seafile_coldstore.errors import SafeError

        with self.assertRaises(SafeError):
            validate_job(
                load_config(self.path),
                {
                    "action": "restore",
                    "root_alias": "restored",
                    "relative_path": "new.bin",
                    "resume": {"offset": 4},
                },
            )
        self.assertEqual(list((pathlib.Path(self.temp.name) / "output").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
