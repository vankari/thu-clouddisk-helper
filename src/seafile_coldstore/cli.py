"""Small CLI with the same policy enforcement as the MCP tools."""

import argparse, json
from .config import load_config
from .engine import Engine
from .errors import SafeError


def main(argv=None):
    p = argparse.ArgumentParser(prog="seafile-coldstore")
    p.add_argument(
        "--config",
        required=True,
        help="Operator-owned JSON policy; never a model-controlled argument.",
    )
    commands = p.add_subparsers(dest="command", required=True)
    for name in ["status", "config-check", "mcp"]:
        commands.add_parser(name)
    for name in ["inspect", "plan"]:
        sub = commands.add_parser(name)
        sub.add_argument("root_alias")
        sub.add_argument("relative_path")
    for name in ["backup", "verify", "archive-status"]:
        sub = commands.add_parser(name)
        sub.add_argument("archive_id")
    sub = commands.add_parser("restore")
    sub.add_argument("archive_id")
    sub.add_argument("root_alias")
    sub.add_argument("relative_path")
    sub.add_argument("--mode", choices=["direct", "relay"], default="direct")
    args = p.parse_args(argv)
    try:
        cfg = load_config(args.config)
        if args.command == "mcp":
            from .mcp_server import serve

            return serve(cfg)
        engine = Engine(cfg)
        if args.command in ["status", "config-check"]:
            result = engine.status()
        elif args.command == "inspect":
            result = engine.inspect_file(args.root_alias, args.relative_path)
        elif args.command == "plan":
            result = engine.plan_backup(args.root_alias, args.relative_path)
        elif args.command == "backup":
            result = engine.backup(args.archive_id)
        elif args.command == "verify":
            result = engine.verify_archive(args.archive_id)
        elif args.command == "archive-status":
            result = engine.archive_status(args.archive_id)
        else:
            result = engine.restore_archive(
                args.archive_id, args.root_alias, args.relative_path, args.mode
            )
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except SafeError as error:
        print(json.dumps({"status": "ERROR", "code": error.code}))
        return 2
    except KeyboardInterrupt:
        print(json.dumps({"status": "INTERRUPTED", "source_deleted": False}))
        return 130
    except Exception:
        print(json.dumps({"status": "ERROR", "code": "OPERATION_FAILED"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
