#!/usr/bin/env python3
"""Roll per-worker summary.*.json files into a single run-level summary.

Reads ``evidence/{TEST_RUN_ID}/summary.*.json`` and emits:

    evidence/{TEST_RUN_ID}/summary.json  — merged totals + coverage matrix

Designed to be the final step of the Jenkins pipeline so the compliance
folder carries one file per run, not one per xdist worker.

Usage:
    python bin/aggregate_summaries.py --run-id <TEST_RUN_ID>
    python bin/aggregate_summaries.py --run-id local  # default

The coverage-matrix portion is authoritative for exemption evidence:
    * scenario_tag   — tag from the Gherkin file (scenario_01 ... scenario_46)
    * worst_outcome  — failed > errored > skipped > passed (alphabet-ordered
                       per the ``order`` dict in conftest.pytest_sessionfinish)
    * jira_issue     — key of any JIRA issue opened by the on-failure hook

Exit code is zero if no merged test failed; non-zero otherwise.  Jenkins
can use this to gate promotion to the compliance upload step.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_OUTCOME_ORDER = {"passed": 0, "skipped": 1, "errored": 2, "failed": 3}


def aggregate(run_dir: Path) -> dict[str, object]:
    summaries = sorted(run_dir.glob("summary.*.json"))
    if not summaries:
        raise SystemExit(f"No per-worker summaries under {run_dir}")

    counts: dict[str, int] = {"passed": 0, "failed": 0, "skipped": 0, "errored": 0}
    scenario_outcomes: dict[str, str] = {}
    jira_issues: dict[str, str] = {}
    tests: list[dict[str, object]] = []

    for src in summaries:
        with src.open() as f:
            data = json.load(f)
        for k, v in data.get("counts", {}).items():
            counts[k] = counts.get(k, 0) + int(v)
        for tag, outcome in data.get("scenario_tag_outcomes", {}).items():
            current = scenario_outcomes.get(tag)
            if current is None or _OUTCOME_ORDER.get(outcome, 0) > _OUTCOME_ORDER.get(current, 0):
                scenario_outcomes[tag] = outcome
        jira_issues.update(data.get("jira_issues_opened", {}))
        tests.extend(data.get("tests", []))

    merged = {
        "run_id": run_dir.name,
        "counts": counts,
        "scenario_tag_outcomes": scenario_outcomes,
        "jira_issues_opened": jira_issues,
        "tests": tests,
    }
    return merged


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", default="local", help="TEST_RUN_ID to aggregate")
    parser.add_argument("--root", default="evidence", help="Evidence root directory")
    args = parser.parse_args(argv)

    run_dir = Path(args.root) / args.run_id
    if not run_dir.is_dir():
        print(f"[aggregate] {run_dir} does not exist", file=sys.stderr)
        return 1

    merged = aggregate(run_dir)
    out_path = run_dir / "summary.json"
    with out_path.open("w") as f:
        json.dump(merged, f, indent=2, default=str)

    counts = merged["counts"]
    print(
        f"[aggregate] run={args.run_id} "
        f"passed={counts['passed']} failed={counts['failed']} "
        f"skipped={counts['skipped']} errored={counts['errored']} "
        f"-> {out_path}"
    )
    return 0 if counts.get("failed", 0) == 0 and counts.get("errored", 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
