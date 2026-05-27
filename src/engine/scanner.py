"""Offline SBOM vulnerability & license-risk matcher with SARIF 2.1.0 export."""
from __future__ import annotations

import json
import pathlib
from dataclasses import asdict, dataclass
from typing import Any

from src.core.sbom import SbomComponent, version_in_range

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True)
class VulnMatch:
    advisory_id: str
    package: str
    installed_version: str
    affected_range: str
    fixed_version: str
    severity: str
    cvss: float
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SbomScanner:
    def __init__(self, advisories: list[dict[str, Any]]) -> None:
        self.advisories = advisories

    @classmethod
    def from_advisory_file(cls, path: str | pathlib.Path) -> SbomScanner:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        return cls(list(data.get("advisories", [])))

    def scan(self, components: list[SbomComponent]) -> list[VulnMatch]:
        matches: list[VulnMatch] = []
        for comp in components:
            for adv in self.advisories:
                if str(adv["package"]).lower() != comp.name:
                    continue
                if adv.get("ecosystem") and str(adv["ecosystem"]).lower() != comp.ecosystem:
                    continue
                if version_in_range(comp.version, str(adv["affected_range"])):
                    matches.append(VulnMatch(
                        advisory_id=str(adv["id"]),
                        package=comp.name,
                        installed_version=comp.version,
                        affected_range=str(adv["affected_range"]),
                        fixed_version=str(adv.get("fixed_version", "upgrade")),
                        severity=str(adv.get("severity", "HIGH")).upper(),
                        cvss=float(adv.get("cvss", 7.5)),
                        summary=str(adv.get("summary", "")),
                    ))
        return sorted(matches, key=lambda m: (-SEVERITY_RANK.get(m.severity, 0), -m.cvss, m.package))

    @staticmethod
    def to_sarif(matches: list[VulnMatch], target_file: str) -> dict[str, Any]:
        lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "sbom-vuln-scanner", "version": "1.0.0"}},
                    "results": [
                        {
                            "ruleId": m.advisory_id,
                            "level": lvl.get(m.severity, "warning"),
                            "message": {"text": f"{m.package}=={m.installed_version} vulnerable ({m.affected_range}; fix >= {m.fixed_version}): {m.summary}"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": target_file}}}],
                        }
                        for m in matches
                    ],
                }
            ],
        }
