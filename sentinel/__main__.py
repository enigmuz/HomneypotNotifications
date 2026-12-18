"""CLI entry point.

    python -m sentinel run                 # start the monitor (default)
    python -m sentinel test-email          # send a sample alert to MAIL_TO
    python -m sentinel parse < logs.txt    # show which lines are parsed as attacker events
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from dotenv import load_dotenv

from .config import Config
from .parser import parse_line


def main() -> int:
    load_dotenv()
    p = argparse.ArgumentParser(prog="sentinel", description="Beelzebub honeypot log monitor + email alerts")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("run", help="start monitoring (default)")
    t = sub.add_parser("test-email", help="send a sample alert email")
    t.add_argument("--ip", default="45.95.147.236", help="IP to use in the sample (default: a public IP)")
    sub.add_parser("parse", help="parse log lines from stdin and print detected events")
    args = p.parse_args()

    cfg = Config.from_env()
    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)

    cmd = args.cmd or "run"
    if cmd == "parse":
        n = 0
        for line in sys.stdin:
            ev = parse_line(line)
            if ev:
                n += 1
                print(f"{ev.ts:%Y-%m-%d %H:%M:%S} {ev.protocol:<5} {ev.source_ip:<40} {ev.status:<12} {ev.summary}")
        print(f"-- {n} attacker events", file=sys.stderr)
        return 0

    problems = cfg.validate()
    if problems:
        for pr in problems:
            logging.error("config: %s", pr)
        return 2

    if cmd == "test-email":
        from .app import send_test_email
        asyncio.run(send_test_email(cfg, args.ip))
        return 0

    from .app import run
    try:
        asyncio.run(run(cfg))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
