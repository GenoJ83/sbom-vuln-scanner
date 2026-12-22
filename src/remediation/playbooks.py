"""Domain-specific incident response playbook lookup and Markdown brief renderer for sbom-vuln-scanner."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1195.001': PlaybookStep('T1195.001', 'Upgrade Vulnerable Dependency', 'Bump vulnerable package to fixed_version, regenerate lockfile and CycloneDX SBOM, and re-run CI.'),
    'T1190': PlaybookStep('T1190', 'Triage High-CVSS Advisories', 'Verify reachability of vulnerable functions and apply compensating WAF/runtime controls if upgrade is deferred.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
