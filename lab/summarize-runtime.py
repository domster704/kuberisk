"""Сводит размеченные результаты, не передавая разметку контроллеру."""

import json
import sys
from datetime import datetime
from pathlib import Path
from statistics import mean


def ratio(n: int, d: int) -> float | None:
    return n / d if d else None


def main() -> None:
    root = Path(sys.argv[1])
    rows = [json.loads(line) for line in (root / "results.jsonl").read_text().splitlines() if line]
    # Снимок в конце раунда обнаруживает поздние инциденты для нормальных сценариев.
    for row in rows:
        snapshot = root / row["run"] / "incidents.snapshot.json"
        if not snapshot.exists():
            continue
        # Учитываем также поздние или частичные инциденты.
        pod = f"kr-{row['scenario']}-{row['run']}"
        row["incidents"] = [
            i for i in json.loads(snapshot.read_text())["items"] if i["spec"]["pod"]["name"] == pod
        ]
    summary = {
        "cases": len(rows),
        "binary_cases": sum(row["truth"] is not None for row in rows),
        "classification": {},
        "failed_checks": [
            f"{r['run']}/{r['scenario']}" for r in rows if r.get("checksOk") is False
        ],
        "actual_block_and_recovery": sum(
            r.get("blocked") is True
            and r.get("recovered") is True
            and r.get("controlOk") is True
            and r.get("apiOk") is True
            and r.get("hubbleDrop") is True
            for r in rows
        ),
        "unexpected_incidents": [
            f"{r['run']}/{r['scenario']}"
            for r in rows
            if not r["expectedFeatures"] and r["incidents"]
        ],
        "false_policy_creations": sum(
            r["truth"] is False
            and any(i["spec"]["response"]["state"] == "policy_created" for i in r["incidents"])
            for r in rows
        ),
    }
    for method in ("B", "B_context", "B_text", "C"):
        pairs = [
            (r["truth"], any(i["spec"]["methods"][method]["attack"] for i in r["incidents"]))
            for r in rows
            if r["truth"] is not None
        ]
        tp = sum(t and p for t, p in pairs)
        tn = sum(not t and not p for t, p in pairs)
        fp = sum(not t and p for t, p in pairs)
        fn = sum(t and not p for t, p in pairs)
        summary["classification"][method] = {
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "accuracy": ratio(tp + tn, len(pairs)),
            "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn),
        }
    incidents = [i for row in rows for i in row["incidents"]]
    delays = [
        (
            datetime.fromisoformat(i["metadata"]["creationTimestamp"])
            - datetime.fromisoformat(i["spec"]["firstEventAt"])
        ).total_seconds()
        for i in incidents
    ]
    llm_ms = [i["spec"]["llmMs"] for i in incidents if i["spec"]["llmStatus"] == "ok"]
    summary["mean_event_to_incident_s"] = mean(delays) if delays else None
    summary["mean_llm_ms"] = mean(llm_ms) if llm_ms else None
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
