#!/usr/bin/env bash
# Ubuntu Linux Hardening, Auditd Setup & Safe Security Event Simulator
# Usage:
#   sudo ./harden-linux.sh             # Harden SSH, UFW, auditd
#   sudo ./harden-linux.sh --simulate  # Generate safe auth/sudo/CPU telemetry for Sentinel KQL testing
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (sudo $0)"
  exit 1
fi

harden_system() {
  echo "[1/4] Updating packages & installing auditd + ufw..."
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd audispd-plugins ufw

  echo "[2/4] Hardening SSH configuration..."
  cat >/etc/ssh/sshd_config.d/99-sec-lab-hardening.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
  sshd -t && systemctl reload ssh || systemctl reload sshd

  echo "[3/4] Configuring UFW firewall (default deny incoming, allow SSH)..."
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow 22/tcp comment 'SSH Admin Access'
  ufw --force enable

  echo "[4/4] Configuring auditd rules for identity & privilege escalation monitoring..."
  cat >/etc/audit/rules.d/99-sec-lab.rules <<'EOF'
-w /etc/passwd -p wa -k identity_changes
-w /etc/shadow -p wa -k identity_changes
-w /etc/sudoers -p wa -k sudoers_changes
-w /etc/sudoers.d/ -p wa -k sudoers_changes
-w /var/log/auth.log -p wa -k auth_log_tamper
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k root_commands
EOF
  augenrules --load
  systemctl enable --now auditd
  echo "Linux hardening complete. Verify with: sudo ufw status && sudo auditctl -l"
}

simulate_telemetry() {
  echo "[SIMULATION] Generating safe Syslog auth failures (SSH brute-force pattern)..."
  for i in $(seq 1 8); do
    logger -p auth.warning -t sshd "Failed password for invalid user attacker${i} from 198.51.100.42 port 54${i}00 ssh2"
  done

  echo "[SIMULATION] Generating safe sudo privilege escalation telemetry..."
  logger -p authpriv.notice -t sudo "secadmin : TTY=pts/0 ; PWD=/home/secadmin ; USER=root ; COMMAND=/bin/cat /etc/shadow"

  echo "[SIMULATION] Generating brief CPU spike (15s) for Azure Monitor Perf alert testing..."
  timeout 15 bash -c 'while true; do :; done' || true

  echo "[SIMULATION] Complete! Check Microsoft Sentinel Logs in 3-5 minutes using kql/threat_hunting_queries.kql."
}

if [[ "${1:-}" == "--simulate" ]]; then
  simulate_telemetry
else
  harden_system
fi
