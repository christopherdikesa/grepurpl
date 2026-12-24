"""Scheduler: turns due schedules into queued audits. Run one instance beside the worker.

CERBERE_DATABASE_URL=postgresql://... grepurpl-scheduler
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
from typing import Any

from cerbere_flow.jobs import QuotaExceeded
from cerbere_flow.platform_store import PostgresPlatformStore

LOGGER = logging.getLogger("grepurpl.scheduler")


def tick(store: Any) -> int:
    """Queue one audit per due schedule. Returns how many were queued."""
    queued = 0
    for schedule in store.claim_due_schedules():
        try:
            audit_id = store.create_job(
                actor_id=schedule["actor_id"],
                source_kind="github",
                repository=schedule["repository"],
                source_ref=schedule["source_ref"],
                engines=tuple(schedule["engines"]),
            )
        except QuotaExceeded:
            LOGGER.warning("schedule %s skipped: owner has too many audits running", schedule["id"])
            continue
        store.set_schedule_last_audit(schedule["id"], audit_id)
        queued += 1
    return queued


def run_scheduler(
    store: Any,
    *,
    poll_seconds: float = 60.0,
    once: bool = False,
    stop: threading.Event | None = None,
) -> int:
    stopper = stop or threading.Event()
    total = 0
    while not stopper.is_set():
        try:
            total += tick(store)
        except Exception:
            LOGGER.exception("scheduler tick failed")
        if once:
            break
        stopper.wait(poll_seconds)
    return total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="grepurpl-scheduler", description=__doc__.split("\n")[0])
    parser.add_argument("--poll", type=float, default=60.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    dsn = os.environ.get("CERBERE_DATABASE_URL", "").strip()
    if not dsn:
        print("grepurpl-scheduler: set CERBERE_DATABASE_URL", file=sys.stderr)
        return 1
    logging.basicConfig(level=logging.INFO)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    run_scheduler(PostgresPlatformStore(dsn), poll_seconds=args.poll, once=args.once, stop=stop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
