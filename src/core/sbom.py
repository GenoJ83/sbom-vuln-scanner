"""CycloneDX JSON & requirements.txt component parsers plus SemVer range evaluation."""
from __future__ import annotations

import json
import pathlib
import re
from dataclasses import dataclass

SEMVER_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")


@dataclass(frozen=True)
class SbomComponent:
    name: str
    version: str
    ecosystem: str = "pypi"
    license_id: str = ""


def parse_version_tuple(version: str) -> tuple[int, int, int]:
    m = SEMVER_RE.match(version.strip().lstrip("v"))
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def version_satisfies_clause(version: str, clause: str) -> bool:
    v = parse_version_tuple(version)
    c = clause.strip()
    for op in ("<=", ">=", "==", "<", ">"):
        if c.startswith(op):
            target = parse_version_tuple(c[len(op):])
            if op == "<=":
                return v <= target
            if op == ">=":
                return v >= target
            if op == "==":
                return v == target
            if op == "<":
                return v < target
            return v > target
    return v == parse_version_tuple(c)


def version_in_range(version: str, expr: str) -> bool:
    return all(version_satisfies_clause(version, part) for part in expr.split(",") if part.strip())


def parse_cyclonedx_file(path: str | pathlib.Path) -> list[SbomComponent]:
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    out: list[SbomComponent] = []
    for comp in data.get("components", []):
        lics = comp.get("licenses", [])
        lic_id = ""
        if lics and isinstance(lics[0], dict):
            lic_obj = lics[0].get("license", {})
            lic_id = str(lic_obj.get("id") or lic_obj.get("name") or "")
        purl = str(comp.get("purl", ""))
        eco = purl.split(":")[1].split("/")[0] if purl.startswith("pkg:") and "/" in purl else "pypi"
        out.append(SbomComponent(
            name=str(comp["name"]).lower(),
            version=str(comp.get("version", "0.0.0")),
            ecosystem=eco.lower(),
            license_id=lic_id,
        ))
    return out


def parse_requirements_file(path: str | pathlib.Path) -> list[SbomComponent]:
    out: list[SbomComponent] = []
    for raw in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "==" not in line:
            continue
        pkg, ver = line.split("==", 1)
        out.append(SbomComponent(name=pkg.strip().lower(), version=ver.strip(), ecosystem="pypi"))
    return out
