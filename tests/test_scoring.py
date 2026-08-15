"""
Tests for the correlation scoring logic. These run standalone -- no DB,
no cluster needed -- so you can validate scoring behavior immediately.

Run with: pytest tests/test_scoring.py -v
"""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from correlation.toxic_combinations import score_row


def base_row(**overrides):
    row = {
        "severity": "high",
        "cve_id": "CVE-2026-0001",
        "package_name": "lodash",
        "version": "4.17.11",
        "publicly_exposed": False,
        "is_privileged": False,
        "runs_as_root": False,
        "host_network": False,
        "grants_cluster_admin": False,
        "grants_wildcard": False,
        "grants_secrets_access": False,
    }
    row.update(overrides)
    return row


def test_low_context_vuln_scores_lower_than_high_context():
    isolated = base_row(severity="high")
    score_isolated, _, _ = score_row(isolated)

    dangerous = base_row(
        severity="high", publicly_exposed=True, is_privileged=True, grants_cluster_admin=True
    )
    score_dangerous, _, _ = score_row(dangerous)

    assert score_dangerous > score_isolated
    assert score_dangerous == 10.0  # capped


def test_worst_case_maps_to_cluster_takeover_technique():
    row = base_row(is_privileged=True, grants_cluster_admin=True)
    _, _, technique = score_row(row)
    assert "cluster-wide" in technique.lower()


def test_public_exposure_maps_to_exploit_public_facing_technique():
    row = base_row(publicly_exposed=True)
    _, _, technique = score_row(row)
    assert "T1190" in technique


def test_reasoning_includes_cve_id():
    row = base_row(cve_id="CVE-2026-9999")
    _, reasoning, _ = score_row(row)
    assert "CVE-2026-9999" in reasoning


def test_hardened_workload_with_critical_cve_scores_moderate():
    """The core promise: a critical CVE in a sealed, hardened workload is
    NOT an emergency. It should score well below the danger threshold,
    because context (not raw severity) is what makes something reachable."""
    hardened = base_row(severity="critical")  # critical CVE, but no context flags
    score, _, _ = score_row(hardened)
    assert score < 5.0, f"hardened critical should score low, got {score}"


def test_context_dominates_severity():
    """A hardened CRITICAL should score lower than an exposed+privileged HIGH.
    This proves context outweighs raw severity -- the whole thesis."""
    hardened_critical = base_row(severity="critical")
    reachable_high = base_row(severity="high", publicly_exposed=True, is_privileged=True)
    assert score_row(reachable_high)[0] > score_row(hardened_critical)[0]


if __name__ == "__main__":
    test_low_context_vuln_scores_lower_than_high_context()
    test_worst_case_maps_to_cluster_takeover_technique()
    test_public_exposure_maps_to_exploit_public_facing_technique()
    test_reasoning_includes_cve_id()
    print("All scoring tests passed.")
