"""Mini-SIEM command line.

    python -m minisiem server      # REST API + detection engine
    python -m minisiem agent       # Windows log collector (admin shell)
    python -m minisiem dashboard   # SOC dashboard (Streamlit)
    python -m minisiem simulate    # send a synthetic attack for demos/tests
    python -m minisiem init-db     # create/upgrade the database
"""
from __future__ import annotations

import argparse
import logging
import os
import subprocess
import sys
from pathlib import Path

from minisiem import __version__
from minisiem.config import PROJECT_ROOT, settings


def cmd_server(args: argparse.Namespace) -> int:
    import uvicorn
    uvicorn.run("minisiem.server.app:app", host=args.host, port=args.port,
                reload=args.reload, log_level=settings.log_level.lower())
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    script = Path(__file__).resolve().parent / "dashboard" / "app.py"
    env = {**os.environ, "PYTHONPATH": str(PROJECT_ROOT)}
    cmd = [sys.executable, "-m", "streamlit", "run", str(script),
           "--server.port", str(args.port), "--server.headless", "true",
           "--browser.gatherUsageStats", "false"]
    try:
        # cwd = project root so Streamlit picks up .streamlit/config.toml (theme)
        return subprocess.call(cmd, env=env, cwd=PROJECT_ROOT)
    except KeyboardInterrupt:
        return 0


def cmd_init_db(_: argparse.Namespace) -> int:
    from minisiem.server.database import SCHEMA_VERSION, init_db
    init_db(settings.db_path)
    print(f"Database ready (schema v{SCHEMA_VERSION}): {settings.db_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="minisiem", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("server", help="run the REST API and detection engine")
    p.add_argument("--host", default=settings.host)
    p.add_argument("--port", type=int, default=settings.port)
    p.add_argument("--reload", action="store_true", help="auto-reload (development)")
    p.set_defaults(func=cmd_server)

    from minisiem.agent import windows_agent
    p = sub.add_parser("agent", help="collect Windows logon events (admin shell)")
    windows_agent.build_parser(p)
    p.set_defaults(func=windows_agent.run)

    p = sub.add_parser("dashboard", help="run the SOC dashboard")
    p.add_argument("--port", type=int, default=8501)
    p.set_defaults(func=cmd_dashboard)

    from minisiem import simulator
    p = sub.add_parser("simulate", help="send synthetic attacks to the server")
    simulator.build_parser(p)
    p.set_defaults(func=simulator.run)

    p = sub.add_parser("init-db", help="create or upgrade the database")
    p.set_defaults(func=cmd_init_db)

    args = parser.parse_args(argv)
    logging.basicConfig(level=settings.log_level,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
