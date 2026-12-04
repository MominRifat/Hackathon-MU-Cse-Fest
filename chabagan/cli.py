"""Command line view of R1 for one scenario.

    python -m chabagan.cli A
    python -m chabagan.cli B --corrected
    python -m chabagan.cli B --objective 0.99 --fill assume_clean
    python -m chabagan.cli A --fixtures path/to/regenerated/fixtures
"""
from __future__ import annotations

import argparse
import sys
from datetime import timedelta, timezone
from pathlib import Path

from chabagan.adapters.config_yaml import load_slo
from chabagan.adapters.fixture.loader import load_scenario
from chabagan.core.burn import error_budget, evaluate_ladder
from chabagan.core.indicator import compare_paths, compute_from_metrics, compute_from_requests
from chabagan.core.slo import FILL_POLICIES

BST = timezone(timedelta(hours=6), "BST")


def _pct(value) -> str:
    return "n/a" if value is None else f"{value * 100:.3f}%"


def _x(value) -> str:
    return "n/a" if value is None else f"{value:.2f}x"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="R1: honest SLI, exclusions and burn-rate ladder")
    parser.add_argument("scenario", help="scenario id, e.g. A")
    parser.add_argument("--corrected", action="store_true", help="use fixtures/corrected (Section 17)")
    parser.add_argument("--fixtures", type=Path, help="fixtures directory (e.g. regenerated with another seed)")
    parser.add_argument("--config", type=Path, help="SLO configuration file (default config/slo.yaml)")
    parser.add_argument("--service", default="payments-api")
    parser.add_argument("--objective", type=float, help="override the configured objective, e.g. 0.99")
    parser.add_argument("--fill", choices=FILL_POLICIES, help="override the long-window fill assumption")
    args = parser.parse_args(argv)

    slo = load_slo(args.service, args.config)
    if args.objective is not None:
        slo = slo.with_objective(args.objective)
    if args.fill:
        slo = slo.with_fill(args.fill)

    sc = load_scenario(args.scenario, corrected=args.corrected, base=args.fixtures)
    tel = sc.telemetry
    by_req = compute_from_requests(tel.observations, tel.window, slo)
    by_met = compute_from_metrics(tel.metrics, tel.window, slo)

    w = tel.window
    print(f"Scenario {sc.id}: {sc.title}  [{sc.reading} reading]  {sc.path.name}")
    print(
        f"Window {w.start.astimezone(BST):%Y-%m-%d %H:%M} - {w.end.astimezone(BST):%H:%M} BST "
        f"({w.seconds:.0f}s)   service {slo.service} measured at {slo.measured_at}   "
        f"objective {slo.objective * 100:g}%"
    )
    for res in (by_req, by_met):
        print(f"\n== {res.path} path ==")
        print(f"  raw:          {res.raw_errors} / {res.raw_total} = {_pct(res.raw_error_rate)}")
        for ex in res.exclusions:
            state = "on " if ex.enabled else "off"
            print(
                f"  [{state}] {ex.rule_id:<22} removed {ex.removed_requests:>6} requests "
                f"({ex.removed_errors} failures); error rate without this rule {_pct(ex.error_rate_without_rule)}"
                + (f"  - {ex.note}" if ex.note else "")
            )
        print(f"  user-visible: {res.user_errors} / {res.user_total} = {_pct(res.user_error_rate)}"
              f"   SLI {_pct(res.indicator)}")
        for note in res.notes:
            print(f"  note: {note}")
        if res.evidence_ids:
            print(f"  evidence: {', '.join(res.evidence_ids)}")

    agreement = compare_paths(by_req, by_met)
    print(f"\nPaths agree: {'yes' if agreement.agree else 'NO'} ({agreement.detail})")

    ladder = evaluate_ladder(by_req, slo)
    print(f"\n== burn-rate ladder (request path; long-window fill: {ladder.fill_policy}) ==")
    print(f"  single window {ladder.single_window.label}: {_x(ladder.single_window.burn)}  (shown for comparison only)")
    for t in ladder.tiers:
        print(
            f"  tier {t.tier}: long {t.long.label:>3} {_x(t.long.burn):>9} [{t.long.basis}]  "
            f"short {t.short.label:>3} {_x(t.short.burn):>9} [{t.short.basis}]  "
            f"threshold {t.factor:g}x -> {'FIRES (' + t.action + ')' if t.fires else 'no'}"
        )
    print(f"  decision: {'PAGE, tier ' + str(ladder.highest_tier) if ladder.pages else 'no page'}")

    budget = error_budget(by_req, slo)
    print("\n== error budget ==")
    print(
        f"  {budget.window_days:g}-day budget {budget.allowed_failures:,.0f} failures; this window charged "
        f"{budget.failures_charged:,} = {_pct(budget.consumed_fraction)} consumed, "
        f"{_pct(budget.remaining_fraction)} remaining"
    )
    print(f"  assumption: {budget.assumption}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
