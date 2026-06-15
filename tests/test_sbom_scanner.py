"""Comprehensive unit and CLI E2E tests for sbom-vuln-scanner."""
from __future__ import annotations

import json
import subprocess
import sys

from src.core.sbom import parse_requirements_file, version_in_range
from src.engine.scanner import SbomScanner


def test_semver_ranges_and_requirements_parsing(tmp_path):
    assert version_in_range("1.26.15", ">=1.26.0,<1.26.18")
    assert not version_in_range("1.26.18", ">=1.26.0,<1.26.18")
    req = tmp_path / "requirements.txt"
    req.write_text("jinja2==3.1.2 # pinned\nurllib3==2.2.0\n", encoding="utf-8")
    comps = parse_requirements_file(req)
    assert len(comps) == 2
    matches = SbomScanner.from_advisory_file("examples/advisories.json").scan(comps)
    assert [m.advisory_id for m in matches] == ["CVE-2024-22195"]


def test_sbom_scan_cli_cdx_requirements_json_and_sarif(tmp_path):
    p = subprocess.run(
        [sys.executable, "-m", "src.cli", "--sbom", "examples/sample_bom.cdx.json", "--advisories", "examples/advisories.json", "--json"],
        capture_output=True, text=True,
    )
    assert p.returncode == 1
    data = json.loads(p.stdout)
    assert data["component_count"] == 3
    assert data["vulnerability_count"] == 2

    ps = subprocess.run(
        [sys.executable, "-m", "src.cli", "--sbom", "examples/sample_bom.cdx.json", "--advisories", "examples/advisories.json", "--format", "sarif", "--fail-level", "none"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(ps.stdout)["version"] == "2.1.0"

    clean_req = tmp_path / "clean.txt"
    clean_req.write_text("cryptography==43.0.1\n", encoding="utf-8")
    pc = subprocess.run(
        [sys.executable, "-m", "src.cli", "--requirements", str(clean_req), "--advisories", "examples/advisories.json"],
        capture_output=True, text=True, check=True,
    )
    assert "CLEAN" in pc.stdout


def test_sbom_cli_inprocess_coverage(tmp_path):
    from src.cli import main as cli_main

    assert cli_main(["--sbom", "examples/sample_bom.cdx.json", "--advisories", "examples/advisories.json"]) == 1
    assert cli_main(["--sbom", "examples/sample_bom.cdx.json", "--advisories", "examples/advisories.json", "--json", "--fail-level", "none"]) == 0
    assert cli_main(["--sbom", "examples/sample_bom.cdx.json", "--advisories", "examples/advisories.json", "--format", "sarif", "--fail-level", "none"]) == 0
    clean_req = tmp_path / "ok.txt"
    clean_req.write_text("cryptography==43.0.1\n", encoding="utf-8")
    assert cli_main(["--requirements", str(clean_req), "--advisories", "examples/advisories.json"]) == 0
