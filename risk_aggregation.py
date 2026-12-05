"""risk_aggregation.py - combine Findings from all scanner modules into one
per-device risk score.

Not just "worst single finding": specific COMBINATIONS of findings are
treated as materially worse than either alone, because that mirrors how
real attacks work (Mirai didn't need an open port OR a default password -
it needed both, together, on the same device).

Scoring is a simple, explainable points system on purpose - easy to defend
in a presentation, not a black box:
  - Each finding contributes points for its severity.
  - A defined set of "combo" rules add bonus points when two specific
    finding types co-occur on the same host.
  - Points are capped at MAX_POINTS (60) and mapped to a final
    LOW/MEDIUM/HIGH/CRITICAL band: 0-7, 8-17, 18-29, 30 and above.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

SEVERITY_POINTS = {"LOW": 1, "MEDIUM": 3, "HIGH": 6, "CRITICAL": 10}

# (issue substring A, issue substring B, bonus points, why)
# Matched case-insensitively against Finding.issue. Order doesn't matter;
# a pair only needs to appear once each on the same host to trigger.
COMBO_RULES = [
    ("no authentication required", "requests failed under load", 4,
     "unauthenticated service that also degrades under load = easy target, no resilience"),
    ("anonymous access allowed", "default credentials accepted", 5,
     "broker allows anonymous AND has a working default login elsewhere - broad access surface"),
    # The canonical Mirai combos (default login + unexpected open port, or
    # + exposed Telnet) are handled explicitly in score_device() below.
]

BAND_THRESHOLDS = [(0, "LOW"), (8, "MEDIUM"), (18, "HIGH"), (30, "CRITICAL")]

# Upper limit on the points a device can score. CRITICAL starts at 30 and has
# no natural ceiling (every extra finding adds points), so we stop at 60,
# twice the CRITICAL threshold. db.normalize_score() uses the same 60 when it
# scales points onto the dashboard's 0-100 bar, so the two stay in step.
MAX_POINTS = 60


@dataclass
class RiskScore:
    node_id: str
    score: float
    severity: str
    last_scanned: datetime
    explanation: list


def _band_for(points):
    band = "LOW"
    for threshold, name in BAND_THRESHOLDS:
        if points >= threshold:
            band = name
    return band


def score_device(node_id, findings, now=None):
    """findings: list of Finding, already filtered to one device (by host,
    or by whatever identifies a node for your deployment - the scanner
    modules key on host; map host -> node_id before calling this if they
    differ)."""
    now = now or datetime.now(timezone.utc)
    points = 0.0
    explanation = []
    for f in findings:
        pts = SEVERITY_POINTS.get(f.severity, 0)
        points += pts
        explanation.append(f"{f.severity} '{f.issue}' (+{pts})")

    issues_lower = [f.issue.lower() for f in findings]
    default_credential_ports = {
        f.port for f in findings if "default credentials accepted" in f.issue.lower()
    }
    unexpected_port_ports = {
        f.port for f in findings if "unexpected open port" in f.issue.lower()
    }
    telnet_ports = {
        f.port for f in findings if "telnet service is running" in f.issue.lower()
    }
    if default_credential_ports & (unexpected_port_ports | telnet_ports):
        points += 8
        if default_credential_ports & unexpected_port_ports:
            explanation.append(
                "COMBO: unexpected open port + working default login = directly exploitable (+8)"
            )
        else:
            explanation.append(
                "COMBO: exposed Telnet service + working default login = directly exploitable (+8)"
            )

    for a, b, bonus, why in COMBO_RULES:
        has_a = any(a in issue for issue in issues_lower)
        has_b = any(b in issue for issue in issues_lower)
        if has_a and has_b:
            points += bonus
            explanation.append(f"COMBO: {why} (+{bonus})")

    if points > MAX_POINTS:
        explanation.append(f"Score capped at {MAX_POINTS} (raw total {points:g})")
        points = MAX_POINTS

    severity = _band_for(points)
    return RiskScore(node_id, points, severity, now, explanation)


def score_all(findings_by_device, now=None):
    """findings_by_device: dict of node_id -> list[Finding]. Returns dict
    of node_id -> RiskScore."""
    return {node_id: score_device(node_id, findings, now)
            for node_id, findings in findings_by_device.items()}


def score_hosts(hosts, findings, host_to_node=None, now=None):
    """Score scanned hosts by node ID, including clean hosts with no findings."""
    host_to_node = host_to_node or {}
    findings_by_device = {}
    for host in hosts:
        findings_by_device.setdefault(host_to_node.get(host, host), [])
    for finding in findings:
        node_id = host_to_node.get(finding.host, finding.host)
        findings_by_device.setdefault(node_id, []).append(finding)
    return score_all(findings_by_device, now)
