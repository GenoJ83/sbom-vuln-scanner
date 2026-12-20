# CycloneDX SBOM & Dependency Vulnerability Scanner

[![CI](https://github.com/GenoJ83/sbom-vuln-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/sbom-vuln-scanner/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/sbom-vuln-scanner/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency offline Software Bill of Materials (SBOM) vulnerability scanner** supporting **CycloneDX 1.4/1.5 JSON** and pinned `requirements.txt` manifests. Performs deterministic **SemVer range matching** against local advisory feeds and exports **SARIF 2.1.0** for air-gapped or CI supply-chain gates.

---

## Architecture

```mermaid
flowchart LR
    BOM["CycloneDX JSON / requirements.txt"] --> Parser["SBOM Component Parser"]
    Adv["Offline Advisory Feed JSON"] --> Matcher["SemVer Range Matcher (SbomScanner)"]
    Parser --> Matcher
    Matcher --> Table["CVSS-Ranked Table"]
    Matcher --> SARIF["SARIF 2.1.0 / JSON"]
    Matcher --> Gate["CI Severity Exit Gate (--fail-level)"]
```

---

## Installation & Quickstart

```bash
git clone https://github.com/GenoJ83/sbom-vuln-scanner.git
cd sbom-vuln-scanner
pip install -e ".[dev]"

# Scan CycloneDX SBOM against offline advisory feed
python -m src.cli --sbom examples/sample_bom.cdx.json --advisories examples/advisories.json

# Export SARIF 2.1.0 for GitHub Security tab
python -m src.cli --sbom examples/sample_bom.cdx.json --advisories examples/advisories.json --format sarif --fail-level none
```

## Captured Scan Output (`examples/sample_bom.cdx.json`, exit code `1`)

```text
SBOM Vulnerability Scan (examples/sample_bom.cdx.json — 3 components)
  [HIGH    ] CVE-2024-22195  jinja2==3.1.2 (fix: 3.1.3) CVSS=7.4
  [MEDIUM  ] CVE-2023-45803  urllib3==1.26.15 (fix: 1.26.18) CVSS=5.9
```

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `sbom-vuln-scanner` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
