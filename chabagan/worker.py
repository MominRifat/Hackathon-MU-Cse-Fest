"""The separate worker process (statement 14A, R17).

    python -m chabagan.worker --name worker-1

Drains the transactional outbox in the shared store: queued actions, Git saga steps and
notifications. Any number of API instances enqueue; any worker may take a message. Stopping the
worker leaves the API up and the incident list readable; queued work resumes when it returns
(a message whose worker died is retried after its lease expires, without a second side effect).
Each loop also evaluates alert (2) - worker stalled or queue too old - and expires overdue saga
approvals (escalated, never auto-approved).
"""
from __future__ import annotations

import argparse
import signal
import sys
import time

from chabagan.bootstrap import build


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="CHA-BAGAN OPS outbox worker")
    ap.add_argument("--name", default="worker-1")
    ap.add_argument("--once", action="store_true", help="drain what is ready, then exit")
    args = ap.parse_args(argv)
    platform = build()
    worker = platform.make_worker(args.name)
    poll = float(platform.runtime.get("worker", {}).get("poll_seconds", 0.5))
    stop = {"now": False}
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__("now", True))
    print(f"[{args.name}] draining the outbox in {platform.db_path}", flush=True)
    last_meta = 0.0
    while not stop["now"]:
        try:
            done = worker.run_once()
            for d in done:
                print(f"[{args.name}] {d}", flush=True)
            if time.monotonic() - last_meta > 5:
                platform.meta_tick()
                last_meta = time.monotonic()
            if args.once and not done:
                break
            if not done:
                time.sleep(poll)
        except Exception as exc:  # the store is unreachable: back off; leases protect claimed messages
            print(f"[{args.name}] loop error: {exc}", file=sys.stderr, flush=True)
            time.sleep(poll * 4)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
