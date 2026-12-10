"""Shared fixtures for the laboratory tooling tests."""

import pytest


@pytest.fixture
def sample_incident():
    return {
        "metadata": {"creationTimestamp": "2026-12-10T10:00:20+00:00"},
        "spec": {
            "firstEventAt": "2026-12-10T10:00:00+00:00",
            "llmMs": 1200,
            "llmStatus": "ok",
            "methods": {
                "B": {"attack": False},
                "B_context": {"attack": True},
                "B_text": {"attack": False},
                "C": {"attack": True},
            },
            "response": {"state": "dry_run"},
            "pod": {"name": "kr-network-denied-run001"},
        },
    }
