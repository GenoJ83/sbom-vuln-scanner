"""Unit tests for MITRE ATT&CK Navigator layer generator."""
from __future__ import annotations

from src.threat_intel.attack_navigator import build_attack_layer


def test_builds_valid_attack_navigator_v45_layer() -> None:
    layer = build_attack_layer(['T1195.001', 'T1190'] + ['T1195.001', 'T1195.001'])
    assert layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id['T1195.001']["score"] == 3
    assert by_id['T1195.001']["color"] == "#dc2626"
