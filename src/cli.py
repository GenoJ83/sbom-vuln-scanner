"""CLI entrypoint (`sbom-scan`) for offline CycloneDX & requirements.txt vulnerability scanning."""
from __future__ import annotations

import argparse
import json
import sys

from src import __version__
from src.core.sbom import parse_cyclonedx_file, parse_requirements_file
from src.engine.scanner import SEVERITY_RANK, SbomScanner


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sbom-scan", description="Offline CycloneDX SBOM & Dependency Vulnerability Scanner")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sbom", type=str, help="Path to CycloneDX JSON SBOM file")
    group.add_argument("--requirements", type=str, help="Path to pinned requirements.txt file")
    parser.add_argument("--advisories", required=True, help="Path to JSON advisory feed")
    parser.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-level", choices=["low", "medium", "high", "critical", "none"], default="high")
    args = parser.parse_args(argv)

    target = args.sbom or args.requirements
    comps = parse_cyclonedx_file(args.sbom) if args.sbom else parse_requirements_file(args.requirements)
    scanner = SbomScanner.from_advisory_file(args.advisories)
    matches = scanner.scan(comps)
    fmt = "json" if args.json else args.format

    if fmt == "json":
        print(json.dumps({"target": target, "component_count": len(comps), "vulnerability_count": len(matches), "matches": [m.to_dict() for m in matches]}, indent=2))
    elif fmt == "sarif":
        print(json.dumps(SbomScanner.to_sarif(matches, str(target)), indent=2))
    else:
        print(f"SBOM Vulnerability Scan ({target} — {len(comps)} components)")
        if not matches:
            print("  CLEAN: 0 known vulnerabilities matched.")
        else:
            for m in matches:
                print(f"  [{m.severity:8s}] {m.advisory_id:15s} {m.package}=={m.installed_version} (fix: {m.fixed_version}) CVSS={m.cvss:.1f}")

    if args.fail_level != "none":
        min_r = SEVERITY_RANK[args.fail_level.upper()]
        if any(SEVERITY_RANK[m.severity] >= min_r for m in matches):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
