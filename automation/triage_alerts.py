#!/usr/bin/env python3
"""
Security Alert Triage & KPI Reporter for Azure Sentinel / Linux Syslog Telemetry.
Analyzes exported Log Analytics / Sentinel JSON alerts, classifies severity,
maps to Incident Response Playbook actions, and computes MTTD/MTTR KPIs.
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PLAYBOOK_MAP = {
    "SSH_BRUTE_FORCE": {
        "severity": "High",
        "playbook_section": "Playbook 1: SSH Brute-Force Containment",
        "recommended_action": "Block source IP in Azure NSG (Priority 110 Deny), verify no accepted logins, rotate keys if compromised.",
    },
    "SUDO_PRIV_ESC": {
        "severity": "High",
        "playbook_section": "Playbook 2: Unauthorized Privilege Escalation",
        "recommended_action": "Audit /etc/sudoers and auditd logs, revoke temporary RBAC/sudo access, isolate VM if unauthorized.",
    },
    "CPU_ANOMALY": {
        "severity": "Medium",
        "playbook_section": "Playbook 3: Compute Resource Anomaly / Cryptojacking Check",
        "recommended_action": "Inspect top/ps/ss on Linux VM, verify cron jobs and systemd units, check outbound NSG flows.",
    },
}


def sample_alerts() -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc).isoformat()
    return [
        {
            "incident_id": "INC-2026-001",
            "rule_type": "SSH_BRUTE_FORCE",
            "host": "vm-linux-sec-01",
            "source_ip": "198.51.100.42",
            "failed_attempts": 8,
            "detected_at": now,
            "mttd_minutes": 3.5,
            "mttr_minutes": 11.0,
        },
        {
            "incident_id": "INC-2026-002",
            "rule_type": "SUDO_PRIV_ESC",
            "host": "vm-linux-sec-01",
            "actor": "secadmin",
            "command": "/bin/cat /etc/shadow",
            "detected_at": now,
            "mttd_minutes": 2.0,
            "mttr_minutes": 9.5,
        },
        {
            "incident_id": "INC-2026-003",
            "rule_type": "CPU_ANOMALY",
            "host": "vm-linux-sec-01",
            "max_cpu_pct": 94.2,
            "detected_at": now,
            "mttd_minutes": 4.0,
            "mttr_minutes": 14.0,
        },
    ]


def triage(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    triaged = []
    mttd_vals, mttr_vals = [], []

    for alert in alerts:
        meta = PLAYBOOK_MAP.get(
            alert.get("rule_type", ""),
            {
                "severity": "Low",
                "playbook_section": "General Triage",
                "recommended_action": "Review raw Syslog/Perf telemetry in Log Analytics.",
            },
        )
        mttd_vals.append(float(alert.get("mttd_minutes", 5.0)))
        mttr_vals.append(float(alert.get("mttr_minutes", 15.0)))
        triaged.append({**alert, **meta})

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_incidents": len(triaged),
        "kpis": {
            "avg_mttd_minutes": round(sum(mttd_vals) / max(len(mttd_vals), 1), 2),
            "avg_mttr_minutes": round(sum(mttr_vals) / max(len(mttr_vals), 1), 2),
            "high_severity_count": sum(1 for a in triaged if a["severity"] == "High"),
        },
        "incidents": triaged,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Triage Azure Sentinel Linux security alerts.")
    parser.add_argument("--input", type=Path, help="Path to JSON file exported from Log Analytics / Sentinel.")
    parser.add_argument("--output", type=Path, default=Path("triage_report.json"), help="Output report path.")
    args = parser.parse_args()

    alerts = json.loads(args.input.read_text(encoding="utf-8")) if args.input else sample_alerts()
    report = triage(alerts)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Triage complete: {report['total_incidents']} incidents | Avg MTTD: {report['kpis']['avg_mttd_minutes']}m | Avg MTTR: {report['kpis']['avg_mttr_minutes']}m")
    print(f"Report saved to: {args.output}")


if __name__ == "__main__":
    main()
