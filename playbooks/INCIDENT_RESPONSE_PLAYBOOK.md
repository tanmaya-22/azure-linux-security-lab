# Incident Response Playbook — Azure Sentinel & Linux Security Lab

## 1. Objectives & Measurable KPIs
| KPI | Target | Measurement Method |
| :--- | :--- | :--- |
| **Mean Time to Detect (MTTD)** | `< 5 minutes` | Time from simulated event to Sentinel Analytics Rule trigger |
| **Mean Time to Respond (MTTR)** | `< 15 minutes` | Time from alert generation to NSG block / remediation |
| **Telemetry Coverage** | `100%` of lab VMs | Heartbeat + Syslog (`auth`, `authpriv`) + Perf DCR active |
| **Exposed Management Ports** | `0` (`0.0.0.0/0` on TCP 22) | Verified by `Export-SentinelReport.ps1` NSG audit |

---

## 2. Threat-Hunting Hypotheses & Detection Gaps

| Hypothesis | Detection Signal (KQL) | Known Detection Gap & Mitigation |
| :--- | :--- | :--- |
| **H1:** External attacker brute-forcing SSH on public VM | `>= 5` `sshd` auth failures from single IP in 5m | *Gap:* Low-and-slow spraying (<5 attempts/5m). *Mitigation:* Add 24h rolling aggregation & enforce SSH key-only auth + IP-restricted NSG. |
| **H2:** Compromised user escalating privileges via `sudo` | `Syslog` `sudo` execution targeting `/etc/shadow`, `/etc/sudoers`, `useradd` | *Gap:* Direct binary execution without `sudo`. *Mitigation:* Enable Linux `auditd` `execve` rules for `euid=0`. |
| **H3:** Unauthorized cryptominer or runaway process on VM | `Perf` `% Processor Time > 80%` sustained > 5m | *Gap:* Short bursts < 60s sampling window. *Mitigation:* Correlate with Linux `ps`/`top` & outbound NSG Flow Logs. |

---

## 3. Response Procedures

### Playbook 1: SSH Brute-Force Attack
1. **Triage:** Run KQL Query #1 and Query #3 to confirm whether any `Accepted` login followed the failures.
2. **Containment:** Add a high-priority `Deny` rule in `nsg-linux-sec-01` for the offending `SourceIP` (or restrict port 22 exclusively to Azure Bastion / Admin IP).
3. **Eradication & Recovery:** Verify `/etc/ssh/sshd_config.d/99-sec-lab-hardening.conf` (`PasswordAuthentication no`, `PermitRootLogin no`). Rotate SSH keys if compromise is suspected.
4. **Post-Incident:** Document source IP, attempt count, MTTD/MTTR, and update analytics thresholds.

### Playbook 2: Unauthorized `sudo` / Privilege Escalation
1. **Triage:** Inspect `Syslog` and `ausearch -k root_commands` / `ausearch -k identity_changes` on the Linux VM.
2. **Containment:** Lock the affected Linux account (`sudo usermod -L <user>`) and revoke Azure RBAC role assignments if tied to an Azure identity.
3. **Remediation:** Restore `/etc/sudoers` from baseline, verify authorized SSH keys in `~/.ssh/authorized_keys`, and re-run `scripts/harden-linux.sh`.

### Playbook 3: Compute Resource Anomaly (CPU/Memory Spike)
1. **Triage:** SSH into VM and run `top -b -n 1`, `ps aux --sort=-%cpu | head -n 15`, and `ss -tulpn` to identify the process and network sockets.
2. **Containment:** Terminate unauthorized processes, check `crontab -l` and `systemctl list-units --type=service --state=running`.
3. **Recovery:** Scale or redeploy clean VM image via Terraform (`terraform/main.tf`) if persistence is found.
