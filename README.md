# Azure Linux VM Monitoring & Security Lab

A hands-on **Microsoft Azure + Linux** lab demonstrating cloud infrastructure setup (VNet, NSG, Ubuntu VM), monitoring with **Azure Monitor & Log Analytics (KQL)**, Linux log analysis with **Python**, and a basic **Incident Response checklist**.

> **Cost Control:** Deployed on-demand via Azure CLI (`scripts/deploy-cli.sh`) and deleted via `scripts/teardown.sh` after capturing screenshots and logs to avoid ongoing Azure charges.

---

## Architecture

```mermaid
flowchart LR
    VNet["Azure VNet (10.10.0.0/16)"] --> NSG["NSG (SSH Restricted to Admin IP)"]
    NSG --> VM["Ubuntu Linux VM\n(UFW + SSH Hardening)"]
    VM -->|"Azure Monitor Agent"| LAW["Azure Monitor & Log Analytics\n(CPU/Memory + Linux Auth Logs)"]
    LAW --> KQL["KQL Queries\n(Failed SSH + CPU Spikes)"]
    VM --> Py["Python Log Parser\n(Suspicious IP Detection)"]
    KQL --> IR["Incident Response Checklist\n(NSG Block & Remediation)"]
```

---

## What This Lab Demonstrates
1. **Azure Networking & Compute:** Isolated VNet, Subnet, NSG firewall restricting SSH (port 22) to an authorized IP, and an Ubuntu 22.04 Linux VM.
2. **Infrastructure & Security Monitoring:** Azure Monitor + Log Analytics collecting VM CPU/memory telemetry and Linux authentication logs (`/var/log/auth.log` / Syslog).
3. **Log Analysis (KQL + Python):** Simple KQL queries (`kql/threat_hunting_queries.kql`) and a Python triage script (`automation/triage_alerts.py`) to spot repeated failed SSH logins and high CPU usage.
4. **Incident Response:** A concise checklist (`playbooks/INCIDENT_RESPONSE_PLAYBOOK.md`) covering log verification, blocking attacker IPs in NSG, and Linux troubleshooting (`top`, `ps`, `ss`).

---

## Quick Start (Azure Cloud Shell)
```bash
git clone https://github.com/tanmaya-22/azure-linux-security-lab.git
cd azure-linux-security-lab
chmod +x scripts/deploy-cli.sh scripts/teardown.sh
./scripts/deploy-cli.sh
```

Tear down when finished to save Azure credits:
```bash
./scripts/teardown.sh
```
