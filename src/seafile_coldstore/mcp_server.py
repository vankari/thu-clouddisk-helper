"""Optional official-SDK stdio server. No HTTP/SSE listener or arbitrary jobs."""

from contextlib import asynccontextmanager
import json, logging, sys, threading
from .errors import SafeError
from .engine import Engine
from .worker import strict_object

ID = {"type": "string", "pattern": "^[a-f0-9]{32}$", "maxLength": 32}
ALIAS = {
    "type": "string",
    "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$",
    "maxLength": 64,
}
RELATIVE = {"type": "string", "minLength": 1, "maxLength": 1024}


def schema(properties, required=()):
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


TOOLS = {
    "storage_status": (
        "Show configured aliases, permissions and bounded state usage.",
        schema({}),
        True,
    ),
    "inspect_file": (
        "Inspect one explicitly scoped file without reading its contents.",
        schema(
            {"root_alias": ALIAS, "relative_path": RELATIVE},
            ["root_alias", "relative_path"],
        ),
        True,
    ),
    "plan_backup": (
        "Record a stable source identity for a proposed archive. Does not upload or delete.",
        schema(
            {"root_alias": ALIAS, "relative_path": RELATIVE},
            ["root_alias", "relative_path"],
        ),
        False,
    ),
    "backup": (
        "Upload a planned file, fully compare cloud readback from offset zero, and retain the source.",
        schema({"archive_id": ID}, ["archive_id"]),
        False,
    ),
    "archive_status": (
        "Read a private local archive receipt, without credentials or capability links.",
        schema({"archive_id": ID}, ["archive_id"]),
        True,
    ),
    "verify_archive": (
        "Fully compare a verified cloud archive against its original source again. Counts toward the transfer budget.",
        schema({"archive_id": ID}, ["archive_id"]),
        False,
    ),
    "restore_archive": (
        "Restore a locally registered verified archive to an explicitly writable alias; never overwrite.",
        schema(
            {
                "archive_id": ID,
                "root_alias": ALIAS,
                "relative_path": RELATIVE,
                "mode": {"type": "string", "enum": ["direct", "relay"]},
            },
            ["archive_id", "root_alias", "relative_path"],
        ),
        False,
    ),
}


def dispatch(engine, name, arguments):
    if name not in TOOLS or not isinstance(arguments, dict):
        raise SafeError("INVALID_TOOL_CALL")
    spec = TOOLS[name][1]
    if set(arguments) - set(spec["properties"]) or not set(spec["required"]).issubset(
        arguments
    ):
        raise SafeError("INVALID_TOOL_ARGUMENTS")
    if any(not isinstance(v, str) or len(v) > 1024 for v in arguments.values()):
        raise SafeError("INVALID_TOOL_ARGUMENTS")
    methods = {
        "storage_status": "status",
        "inspect_file": "inspect_file",
        "plan_backup": "plan_backup",
        "backup": "backup",
        "archive_status": "archive_status",
        "verify_archive": "verify_archive",
        "restore_archive": "restore_archive",
    }
    return getattr(engine, methods[name])(**arguments)


@asynccontextmanager
async def bounded_stdio():
    """Official message types with bounded UTF-8 NDJSON and no raw exception logs."""
    import anyio
    from mcp import types
    from mcp.shared.message import SessionMessage

    incoming, read = anyio.create_memory_object_stream(0)
    write, outgoing = anyio.create_memory_object_stream(0)

    async def read_messages():
        faults = 0
        async with incoming:
            while True:
                raw = await anyio.to_thread.run_sync(
                    lambda: sys.stdin.buffer.readline(65537), abandon_on_cancel=True
                )
                if not raw:
                    return
                if len(raw) > 65536 or not raw.endswith(b"\n"):
                    return
                try:
                    value = strict_object(raw)
                    message = types.JSONRPCMessage.model_validate(value)
                except Exception:
                    faults += 1
                    error = types.JSONRPCMessage(
                        types.JSONRPCError(
                            jsonrpc="2.0",
                            id=None,
                            error=types.ErrorData(
                                code=-32700, message="Invalid bounded JSON message"
                            ),
                        )
                    )
                    await write.send(SessionMessage(error))
                    if faults >= 3:
                        return
                    continue
                await incoming.send(SessionMessage(message))

    async def write_messages():
        async with outgoing:
            async for message in outgoing:
                raw = (
                    message.message.model_dump_json(by_alias=True, exclude_none=True)
                    + "\n"
                ).encode("utf-8")
                if len(raw) > 65536:
                    raise SafeError("MCP_OUTPUT_LIMIT")
                await anyio.to_thread.run_sync(
                    lambda: (sys.stdout.buffer.write(raw), sys.stdout.buffer.flush())
                )

    async with anyio.create_task_group() as group:
        group.start_soon(read_messages)
        group.start_soon(write_messages)
        try:
            yield read, write
        finally:
            group.cancel_scope.cancel()


def serve(cfg):
    try:
        import anyio
        from mcp.server.lowlevel import Server
        from mcp import types
    except ImportError:
        raise SafeError("INSTALL_MCP_EXTRA") from None
    # Validation errors must never echo untrusted arguments or secret-like inputs.
    logger = logging.getLogger("mcp")
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    server = Server("seafile-coldstore", version="0.1.0")
    engine = Engine(cfg)
    gate = threading.BoundedSemaphore(1)

    @server.list_tools()
    async def list_tools():
        return [
            types.Tool(
                name=name,
                description=description,
                inputSchema=spec,
                annotations=types.ToolAnnotations(
                    readOnlyHint=readonly,
                    destructiveHint=False,
                    idempotentHint=name
                    in {"storage_status", "inspect_file", "archive_status"},
                    openWorldHint=name
                    in {"backup", "verify_archive", "restore_archive"},
                ),
            )
            for name, (description, spec, readonly) in TOOLS.items()
        ]

    @server.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        acquired = gate.acquire(blocking=False)
        try:
            if not acquired:
                raise SafeError("TOOL_BUSY")
            result = await anyio.to_thread.run_sync(
                lambda: dispatch(engine, name, arguments)
            )
            return types.CallToolResult(
                content=[
                    types.TextContent(
                        type="text", text=json.dumps(result, ensure_ascii=True)
                    )
                ],
                structuredContent=result,
            )
        except SafeError as error:
            result = {"status": "ERROR", "code": error.code}
        except Exception:
            result = {"status": "ERROR", "code": "OPERATION_FAILED"}
        finally:
            if acquired:
                gate.release()
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(result))],
            structuredContent=result,
            isError=True,
        )

    async def run():
        async with bounded_stdio() as (read, write):
            await server.run(read, write, server.create_initialization_options())

    anyio.run(run)
    return 0


def main():
    import argparse
    from .config import load_config

    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    try:
        return serve(load_config(args.config))
    except Exception:
        print("MCP_START_FAILED", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
