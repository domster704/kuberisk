"""Tests for experiment result aggregation and classification metrics."""

import json

from tools.summarize_runtime import build_summary, classification, ratio


def test_ratio_returns_none_for_zero_denominator():
    assert ratio(0, 0) is None
    assert ratio(1, 2) == 0.5


def test_classification_calculates_metrics(sample_incident):
    rows = [
        {
            "truth": True,
            "incidents": [sample_incident],
        },
        {
            "truth": False,
            "incidents": [],
        },
    ]

    metrics = classification(rows, "C")

    assert metrics == {
        "tp": 1,
        "tn": 1,
        "fp": 0,
        "fn": 0,
        "accuracy": 1.0,
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
    }


def test_build_summary_preserves_expected_result_schema(tmp_path, sample_incident):
    rows = [
        {
            "run": "run001",
            "scenario": "network-denied",
            "truth": True,
            "expectedFeatures": ["X1", "X2", "X3"],
            "incidents": [sample_incident],
            "checksOk": True,
            "blocked": True,
            "recovered": True,
            "controlOk": True,
            "apiOk": True,
            "hubbleDrop": True,
        },
        {
            "run": "run001",
            "scenario": "normal",
            "truth": False,
            "expectedFeatures": [],
            "incidents": [],
            "checksOk": True,
        },
    ]
    (tmp_path / "results.jsonl").write_text(
        "\n".join(json.dumps(row) for row in rows),
        encoding="utf-8",
    )

    summary = build_summary(tmp_path)

    assert summary["cases"] == 2
    assert summary["binary_cases"] == 2
    assert summary["failed_checks"] == []
    assert summary["unexpected_incidents"] == []
    assert summary["false_policy_creations"] == 0
    assert summary["actual_block_and_recovery"] == 1
    assert summary["classification"]["C"]["tp"] == 1
    assert summary["classification"]["C"]["tn"] == 1
    assert summary["mean_event_to_incident_s"] == 20.0
    assert summary["mean_llm_ms"] == 1200


def test_final_incident_snapshot_is_used(tmp_path, sample_incident):
    (tmp_path / "run001").mkdir()
    snapshot_incident = json.loads(json.dumps(sample_incident))
    snapshot_incident["spec"]["pod"]["name"] = "kr-network-denied-run001"

    (tmp_path / "results.jsonl").write_text(
        json.dumps(
            {
                "run": "run001",
                "scenario": "network-denied",
                "truth": True,
                "expectedFeatures": ["X1"],
                "incidents": [],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "run001" / "incidents.snapshot.json").write_text(
        json.dumps({"items": [snapshot_incident]}),
        encoding="utf-8",
    )

    summary = build_summary(tmp_path)

    assert summary["classification"]["C"]["tp"] == 1
