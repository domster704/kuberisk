"""Build a metrics summary from runtime experiment results."""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from statistics import mean
from typing import Any

METHODS = ("B", "B_context", "B_text", "C")
Json = dict[str, Any]


def ratio(numerator: int, denominator: int) -> float | None:
    """Return a ratio, or None when its denominator is zero."""
    return numerator / denominator if denominator else None


def load_results(root: Path) -> list[Json]:
    """Load newline-delimited experiment results."""
    path = root / "results.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def attach_final_incidents(rows: list[Json], root: Path) -> None:
    """Replace per-step incident lists with final snapshots when available."""
    for row in rows:
        snapshot = root / row["run"] / "incidents.snapshot.json"
        if not snapshot.exists():
            continue

        pod_name = f"kr-{row['scenario']}-{row['run']}"
        items = json.loads(snapshot.read_text(encoding="utf-8")).get("items", [])
        row["incidents"] = [
            item for item in items if item.get("spec", {}).get("pod", {}).get("name") == pod_name
        ]


def classification(rows: list[Json], method: str) -> Json:
    """Calculate binary classification metrics for one detector."""
    pairs = [
        (
            row["truth"],
            any(incident["spec"]["methods"][method]["attack"] for incident in row["incidents"]),
        )
        for row in rows
        if row["truth"] is not None
    ]

    true_positive = sum(actual and predicted for actual, predicted in pairs)
    true_negative = sum(not actual and not predicted for actual, predicted in pairs)
    false_positive = sum(not actual and predicted for actual, predicted in pairs)
    false_negative = sum(actual and not predicted for actual, predicted in pairs)

    return {
        "tp": true_positive,
        "tn": true_negative,
        "fp": false_positive,
        "fn": false_negative,
        "accuracy": ratio(true_positive + true_negative, len(pairs)),
        "precision": ratio(true_positive, true_positive + false_positive),
        "recall": ratio(true_positive, true_positive + false_negative),
        "f1": ratio(
            2 * true_positive,
            2 * true_positive + false_positive + false_negative,
        ),
    }


def build_summary(root: Path) -> Json:
    """Build the same summary schema used by the experiment scripts."""
    rows = load_results(root)
    attach_final_incidents(rows, root)

    summary: Json = {
        "cases": len(rows),
        "binary_cases": sum(row["truth"] is not None for row in rows),
        "classification": {},
        "failed_checks": [
            f"{row['run']}/{row['scenario']}" for row in rows if row.get("checksOk") is False
        ],
        "actual_block_and_recovery": sum(
            row.get("blocked") is True
            and row.get("recovered") is True
            and row.get("controlOk") is True
            and row.get("apiOk") is True
            and row.get("hubbleDrop") is True
            for row in rows
        ),
        "unexpected_incidents": [
            f"{row['run']}/{row['scenario']}"
            for row in rows
            if not row.get("expectedFeatures", []) and row["incidents"]
        ],
        "false_policy_creations": sum(
            row["truth"] is False
            and any(
                incident["spec"]["response"]["state"] == "policy_created"
                for incident in row["incidents"]
            )
            for row in rows
        ),
    }

    summary["classification"] = {method: classification(rows, method) for method in METHODS}

    incidents = [incident for row in rows for incident in row["incidents"]]
    delays = [
        (
            datetime.fromisoformat(incident["metadata"]["creationTimestamp"])
            - datetime.fromisoformat(incident["spec"]["firstEventAt"])
        ).total_seconds()
        for incident in incidents
    ]
    llm_times = [
        incident["spec"]["llmMs"] for incident in incidents if incident["spec"]["llmStatus"] == "ok"
    ]

    summary["mean_event_to_incident_s"] = mean(delays) if delays else None
    summary["mean_llm_ms"] = mean(llm_times) if llm_times else None

    return summary


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(f"Usage: {Path(sys.argv[0]).name} RESULTS_DIRECTORY", file=sys.stderr)
        return 2

    summary = build_summary(Path(args[0]))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
