"""Static checks for the Helm chart's security-sensitive contracts."""

import json
from pathlib import Path

from kuberisk import __version__

ROOT = Path(__file__).parents[1]
CHART = ROOT / "charts" / "kuberisk"


def test_chart_and_application_versions_match() -> None:
    chart = (CHART / "Chart.yaml").read_text(encoding="utf-8")
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert "version: 0.5.1" in chart
    assert 'appVersion: "0.5.1"' in chart
    assert 'version = "0.5.1"' in project
    assert __version__ == "0.5.1"


def test_rbac_is_split_and_policy_writer_is_opt_in() -> None:
    templates = CHART / "templates"

    assert not (templates / "rbac.yaml").exists()
    assert (templates / "rbac" / "tetragon-reader.yaml").is_file()
    assert (templates / "rbac" / "security-system-reader.yaml").is_file()
    assert (templates / "rbac" / "security-lab-controller.yaml").is_file()

    writer = (templates / "rbac" / "security-lab-policy-writer.yaml").read_text(encoding="utf-8")

    assert "{{- if .Values.response.enabled }}" in writer
    assert "verbs: [create]" in writer


def test_values_schema_is_valid_json_and_has_response_guard() -> None:
    schema = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))

    assert schema["type"] == "object"
    assert "response" in schema["required"]
    assert schema["properties"]["response"]["properties"]["enabled"]["type"] == "boolean"
