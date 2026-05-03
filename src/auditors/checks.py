"""
checks.py — All security audit checks
Covers: users, SSH, firewall, kernel, filesystem, services, packages, network
"""

from __future__ import annotations
import os
import subprocess
from src.auditors.engine import CheckResult, Severity, check, _run, _file_contains, _file_readable


# ══════════════════════════════════════════════════════════════════════
# USERS & AUTHENTICATION
# ══════════════════════════════════════════════════════════════════════

@check("Users & Auth")
def check_root_login_disabled() -> CheckResult:
    path = "/etc/ssh/sshd_config"
    has_no_root = _file_contains(path, r"^PermitRootLogin\s+(no|prohibit-password)")
    has_root_yes = _file_contains(path, r"^PermitRootLogin\s+yes")
    if has_root_yes:
        return CheckResult("USR-001", "Users & Auth", "SSH Root Login", Severity.CRITICAL,
            "FAIL", "PermitRootLogin is set to 'yes'.",
            "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd.",
            "CIS RHEL 5.2.10")
    if has_no_root:
        return CheckResult("USR-001", "Users & Auth", "SSH Root Login", Severity.CRITICAL,
            "PASS", "Root login via SSH is disabled.", "")
    return CheckResult("USR-001", "Users & Auth", "SSH Root Login", Severity.HIGH,
        "WARN", "PermitRootLogin not explicitly configured — default may allow root.",
        "Explicitly set 'PermitRootLogin no' in /etc/ssh/sshd_config.",
        "CIS RHEL 5.2.10")


@check("Users & Auth")
def check_empty_passwords() -> CheckResult:
    rc, out, _ = _run("awk -F: '($2 == \"\") {print $1}' /etc/shadow 2>/dev/null")
    if rc != 0:
        return CheckResult("USR-002", "Users & Auth", "Empty Passwords", Severity.CRITICAL,
            "WARN", "Could not read /etc/shadow (run as root for full audit).",
            "Run sysguard with sudo for complete results.")
    if out:
        return CheckResult("USR-002", "Users & Auth", "Empty Passwords", Severity.CRITICAL,
            "FAIL", f"Accounts with empty passwords: {out}",
            "Set a password: passwd <username> or lock: passwd -l <username>",
            "CIS 6.2.1")
    return CheckResult("USR-002", "Users & Auth", "Empty Passwords", Severity.CRITICAL,
        "PASS", "No accounts with empty passwords found.")


@check("Users & Auth")
def check_uid_zero_accounts() -> CheckResult:
    rc, out, _ = _run("awk -F: '($3 == 0) {print $1}' /etc/passwd")
    accounts = [a for a in out.splitlines() if a]
    non_root = [a for a in accounts if a != "root"]
    if non_root:
        return CheckResult("USR-003", "Users & Auth", "UID 0 Accounts", Severity.CRITICAL,
            "FAIL", f"Non-root accounts with UID 0: {', '.join(non_root)}",
            "Investigate and remove or reassign: usermod -u <new_uid> <user>",
            "CIS 6.2.4")
    return CheckResult("USR-003", "Users & Auth", "UID 0 Accounts", Severity.CRITICAL,
        "PASS", "Only root has UID 0.")


@check("Users & Auth")
def check_password_max_age() -> CheckResult:
    rc, out, _ = _run("grep ^PASS_MAX_DAYS /etc/login.defs")
    try:
        days = int(out.split()[1])
        if days > 90 or days == -1 or days == 99999:
            return CheckResult("USR-004", "Users & Auth", "Password Max Age", Severity.MEDIUM,
                "FAIL", f"PASS_MAX_DAYS={days} — passwords may never expire.",
                "Set PASS_MAX_DAYS 90 in /etc/login.defs",
                "CIS 5.4.1.1")
        return CheckResult("USR-004", "Users & Auth", "Password Max Age", Severity.MEDIUM,
            "PASS", f"Password max age is {days} days.")
    except Exception:
        return CheckResult("USR-004", "Users & Auth", "Password Max Age", Severity.MEDIUM,
            "WARN", "Could not determine PASS_MAX_DAYS.",
            "Check /etc/login.defs manually.")


@check("Users & Auth")
def check_sudo_nopasswd() -> CheckResult:
    rc, out, _ = _run("grep -rE 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null")
    if out:
        return CheckResult("USR-005", "Users & Auth", "Sudo NOPASSWD", Severity.HIGH,
            "WARN", f"NOPASSWD entries found in sudoers:\n{out}",
            "Review and remove NOPASSWD entries unless strictly required.",
            "CIS 5.3.4")
    return CheckResult("USR-005", "Users & Auth", "Sudo NOPASSWD", Severity.HIGH,
        "PASS", "No NOPASSWD entries in sudoers.")


# ══════════════════════════════════════════════════════════════════════
# SSH CONFIGURATION
# ══════════════════════════════════════════════════════════════════════

@check("SSH")
def check_ssh_protocol() -> CheckResult:
    # SSH protocol 1 is obsolete; modern OpenSSH only supports 2
    rc, out, _ = _run("ssh -V 2>&1")
    if "OpenSSH" in out:
        return CheckResult("SSH-001", "SSH", "SSH Protocol Version", Severity.HIGH,
            "PASS", f"OpenSSH in use ({out.split()[0]}). Protocol 1 not supported.")
    return CheckResult("SSH-001", "SSH", "SSH Protocol Version", Severity.HIGH,
        "INFO", "Could not verify SSH version.", "Ensure OpenSSH >= 8.x is installed.")


@check("SSH")
def check_ssh_password_auth() -> CheckResult:
    path = "/etc/ssh/sshd_config"
    has_key_only = _file_contains(path, r"^PasswordAuthentication\s+no")
    has_pass_yes = _file_contains(path, r"^PasswordAuthentication\s+yes")
    if has_key_only:
        return CheckResult("SSH-002", "SSH", "SSH Password Auth", Severity.HIGH,
            "PASS", "SSH password authentication is disabled (key-only).")
    if has_pass_yes:
        return CheckResult("SSH-002", "SSH", "SSH Password Auth", Severity.HIGH,
            "WARN", "SSH password authentication is enabled.",
            "Set 'PasswordAuthentication no' and use SSH keys instead.",
            "CIS 5.2.12")
    return CheckResult("SSH-002", "SSH", "SSH Password Auth", Severity.HIGH,
        "WARN", "PasswordAuthentication not explicitly set.",
        "Explicitly set 'PasswordAuthentication no' in sshd_config.")


@check("SSH")
def check_ssh_port() -> CheckResult:
    rc, out, _ = _run("grep -E '^Port' /etc/ssh/sshd_config")
    if not out or "22" in out:
        return CheckResult("SSH-003", "SSH", "SSH Default Port", Severity.LOW,
            "WARN", "SSH is running on default port 22.",
            "Consider changing to a non-standard port to reduce automated scans.",
            "Defense in depth")
    return CheckResult("SSH-003", "SSH", "SSH Default Port", Severity.LOW,
        "PASS", f"SSH configured on non-default port: {out}")


@check("SSH")
def check_ssh_max_auth_tries() -> CheckResult:
    rc, out, _ = _run("grep -E '^MaxAuthTries' /etc/ssh/sshd_config")
    try:
        val = int(out.split()[1])
        if val > 4:
            return CheckResult("SSH-004", "SSH", "SSH MaxAuthTries", Severity.MEDIUM,
                "FAIL", f"MaxAuthTries={val} — too many allowed attempts.",
                "Set 'MaxAuthTries 3' in sshd_config.", "CIS 5.2.7")
        return CheckResult("SSH-004", "SSH", "SSH MaxAuthTries", Severity.MEDIUM,
            "PASS", f"MaxAuthTries={val}.")
    except Exception:
        return CheckResult("SSH-004", "SSH", "SSH MaxAuthTries", Severity.MEDIUM,
            "WARN", "MaxAuthTries not explicitly set (default is 6).",
            "Set 'MaxAuthTries 3' in sshd_config.", "CIS 5.2.7")


# ══════════════════════════════════════════════════════════════════════
# FIREWALL
# ══════════════════════════════════════════════════════════════════════

@check("Firewall")
def check_firewall_active() -> CheckResult:
    # Check UFW, firewalld, or nftables
    for fw, cmd in [
        ("UFW",       "ufw status | grep -qi 'Status: active'"),
        ("firewalld", "systemctl is-active firewalld 2>/dev/null | grep -q active"),
        ("nftables",  "systemctl is-active nftables 2>/dev/null | grep -q active"),
        ("iptables",  "iptables -L INPUT 2>/dev/null | grep -qv 'ACCEPT all'"),
    ]:
        rc, _, _ = _run(cmd)
        if rc == 0:
            return CheckResult("FW-001", "Firewall", "Firewall Active", Severity.CRITICAL,
                "PASS", f"{fw} is active.")
    return CheckResult("FW-001", "Firewall", "Firewall Active", Severity.CRITICAL,
        "FAIL", "No active firewall detected (UFW, firewalld, nftables, iptables).",
        "Enable a firewall: sudo systemctl enable --now firewalld",
        "CIS 3.5")


@check("Firewall")
def check_open_ports() -> CheckResult:
    rc, out, _ = _run("ss -tlnp 2>/dev/null | tail -n +2")
    if not out:
        rc, out, _ = _run("netstat -tlnp 2>/dev/null | tail -n +2")
    lines = [l for l in out.splitlines() if l.strip()]
    risky = []
    risky_ports = {"21", "23", "25", "110", "143", "512", "513", "514"}
    for line in lines:
        for port in risky_ports:
            if f":{port} " in line or f":{port}\t" in line:
                risky.append(f"Port {port}: {line.strip()}")
    if risky:
        return CheckResult("FW-002", "Firewall", "Risky Open Ports", Severity.HIGH,
            "FAIL", "Potentially risky ports are open:\n" + "\n".join(risky),
            "Disable unused services: systemctl disable <service>",
            "CIS 2.2")
    return CheckResult("FW-002", "Firewall", "Risky Open Ports", Severity.HIGH,
        "PASS", f"No obviously risky ports detected. {len(lines)} listening sockets found.")


# ══════════════════════════════════════════════════════════════════════
# KERNEL & SYSCTL
# ══════════════════════════════════════════════════════════════════════

def _sysctl(key: str) -> str:
    rc, out, _ = _run(f"sysctl -n {key} 2>/dev/null")
    return out.strip()


@check("Kernel")
def check_kernel_aslr() -> CheckResult:
    val = _sysctl("kernel.randomize_va_space")
    if val == "2":
        return CheckResult("KRN-001", "Kernel", "ASLR (Address Space Layout Randomization)",
            Severity.HIGH, "PASS", "ASLR fully enabled (value=2).")
    if val == "1":
        return CheckResult("KRN-001", "Kernel", "ASLR",
            Severity.HIGH, "WARN", "ASLR partially enabled (value=1).",
            "Set kernel.randomize_va_space=2 in /etc/sysctl.d/99-hardening.conf",
            "CIS 1.6.2")
    return CheckResult("KRN-001", "Kernel", "ASLR",
        Severity.HIGH, "FAIL", f"ASLR disabled (value={val or 'unknown'}).",
        "echo 'kernel.randomize_va_space=2' >> /etc/sysctl.d/99-hardening.conf && sysctl -p",
        "CIS 1.6.2")


@check("Kernel")
def check_ip_forwarding() -> CheckResult:
    val = _sysctl("net.ipv4.ip_forward")
    if val == "0":
        return CheckResult("KRN-002", "Kernel", "IP Forwarding", Severity.MEDIUM,
            "PASS", "IP forwarding is disabled.")
    return CheckResult("KRN-002", "Kernel", "IP Forwarding", Severity.MEDIUM,
        "WARN", f"IP forwarding is enabled (net.ipv4.ip_forward={val}).",
        "Disable unless this system is a router: net.ipv4.ip_forward=0",
        "CIS 3.1.1")


@check("Kernel")
def check_icmp_redirects() -> CheckResult:
    val = _sysctl("net.ipv4.conf.all.accept_redirects")
    if val == "0":
        return CheckResult("KRN-003", "Kernel", "ICMP Redirects", Severity.MEDIUM,
            "PASS", "ICMP redirects acceptance is disabled.")
    return CheckResult("KRN-003", "Kernel", "ICMP Redirects", Severity.MEDIUM,
        "FAIL", "System accepts ICMP redirects — susceptible to routing table manipulation.",
        "Set net.ipv4.conf.all.accept_redirects=0 in sysctl.d",
        "CIS 3.2.2")


@check("Kernel")
def check_sysrq() -> CheckResult:
    val = _sysctl("kernel.sysrq")
    if val == "0":
        return CheckResult("KRN-004", "Kernel", "SysRq Key", Severity.LOW,
            "PASS", "SysRq is disabled.")
    return CheckResult("KRN-004", "Kernel", "SysRq Key", Severity.LOW,
        "WARN", f"SysRq is enabled (value={val}). Can be abused for local attacks.",
        "Set kernel.sysrq=0 in /etc/sysctl.d/99-hardening.conf", "CIS 1.6.1")


@check("Kernel")
def check_core_dumps() -> CheckResult:
    val = _sysctl("fs.suid_dumpable")
    rc, limits, _ = _run("grep -E '^\\*.*core' /etc/security/limits.conf 2>/dev/null")
    if val == "0":
        return CheckResult("KRN-005", "Kernel", "SUID Core Dumps", Severity.MEDIUM,
            "PASS", "SUID core dumps are disabled (fs.suid_dumpable=0).")
    return CheckResult("KRN-005", "Kernel", "SUID Core Dumps", Severity.MEDIUM,
        "WARN", f"fs.suid_dumpable={val} — SUID programs can create core dumps.",
        "Set fs.suid_dumpable=0 in sysctl.d", "CIS 1.6.1")


# ══════════════════════════════════════════════════════════════════════
# FILESYSTEM & PERMISSIONS
# ══════════════════════════════════════════════════════════════════════

@check("Filesystem")
def check_world_writable_files() -> CheckResult:
    rc, out, _ = _run(
        "find / -xdev -type f -perm -002 2>/dev/null "
        "! -path '/proc/*' ! -path '/sys/*' ! -path '/dev/*' "
        "! -path '/run/*' ! -path '/tmp/*' ! -path '/var/tmp/*' | head -20"
    )
    files = [f for f in out.splitlines() if f.strip()]
    if files:
        return CheckResult("FS-001", "Filesystem", "World-Writable Files", Severity.HIGH,
            "FAIL", f"Found {len(files)} world-writable files:\n" + "\n".join(files[:10]),
            "Remove world-write permission: chmod o-w <file>",
            "CIS 6.1.10")
    return CheckResult("FS-001", "Filesystem", "World-Writable Files", Severity.HIGH,
        "PASS", "No world-writable files found outside /tmp and /var/tmp.")


@check("Filesystem")
def check_passwd_permissions() -> CheckResult:
    rc, out, _ = _run("stat -c '%a %n' /etc/passwd /etc/shadow /etc/group 2>/dev/null")
    issues = []
    expected = {"/etc/passwd": "644", "/etc/shadow": "640", "/etc/group": "644"}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        perm, path = parts[0], parts[1]
        exp = expected.get(path)
        if exp and int(perm, 8) > int(exp, 8):
            issues.append(f"{path}: {perm} (expected {exp})")
    if issues:
        return CheckResult("FS-002", "Filesystem", "Critical File Permissions", Severity.HIGH,
            "FAIL", "Overly permissive critical files:\n" + "\n".join(issues),
            "chmod 644 /etc/passwd; chmod 640 /etc/shadow; chmod 644 /etc/group",
            "CIS 6.1.2-6.1.6")
    return CheckResult("FS-002", "Filesystem", "Critical File Permissions", Severity.HIGH,
        "PASS", "Critical file permissions (/etc/passwd, /etc/shadow, /etc/group) are correct.")


@check("Filesystem")
def check_tmp_noexec() -> CheckResult:
    rc, out, _ = _run("findmnt -n -o OPTIONS /tmp 2>/dev/null")
    if "noexec" in out:
        return CheckResult("FS-003", "Filesystem", "/tmp noexec", Severity.MEDIUM,
            "PASS", "/tmp is mounted with noexec.")
    return CheckResult("FS-003", "Filesystem", "/tmp noexec", Severity.MEDIUM,
        "WARN", "/tmp is not mounted with noexec option.",
        "Add 'noexec' to /tmp mount options in /etc/fstab.",
        "CIS 1.1.3")


# ══════════════════════════════════════════════════════════════════════
# SERVICES
# ══════════════════════════════════════════════════════════════════════

@check("Services")
def check_unnecessary_services() -> CheckResult:
    unnecessary = [
        "telnet", "rsh", "rlogin", "rexec",
        "ypserv", "tftp", "talk", "ntalk",
        "chargen", "daytime", "echo",
    ]
    active = []
    for svc in unnecessary:
        rc, out, _ = _run(f"systemctl is-active {svc} 2>/dev/null")
        if out == "active":
            active.append(svc)
    if active:
        return CheckResult("SVC-001", "Services", "Unnecessary Services", Severity.HIGH,
            "FAIL", f"Legacy/unnecessary services running: {', '.join(active)}",
            "Disable: systemctl disable --now " + " ".join(active),
            "CIS 2.1")
    return CheckResult("SVC-001", "Services", "Unnecessary Services", Severity.HIGH,
        "PASS", "No known unnecessary legacy services detected.")


@check("Services")
def check_cron_permissions() -> CheckResult:
    rc, out, _ = _run("stat -c '%a %U' /etc/crontab 2>/dev/null")
    try:
        perm, owner = out.split()
        if owner != "root" or int(perm, 8) > 0o600:
            return CheckResult("SVC-002", "Services", "Crontab Permissions", Severity.MEDIUM,
                "FAIL", f"/etc/crontab: mode={perm}, owner={owner}",
                "chown root:root /etc/crontab && chmod 600 /etc/crontab",
                "CIS 5.1.2")
        return CheckResult("SVC-002", "Services", "Crontab Permissions", Severity.MEDIUM,
            "PASS", "/etc/crontab has correct permissions (600, root).")
    except Exception:
        return CheckResult("SVC-002", "Services", "Crontab Permissions", Severity.MEDIUM,
            "INFO", "Could not stat /etc/crontab — may not exist.")


# ══════════════════════════════════════════════════════════════════════
# PACKAGES & UPDATES
# ══════════════════════════════════════════════════════════════════════

@check("Packages")
def check_package_updates() -> CheckResult:
    # Detect distro and check for updates
    rc, out, _ = _run("which dnf 2>/dev/null || which apt 2>/dev/null || which pacman 2>/dev/null")
    pkg = os.path.basename(out.strip()) if out else ""

    if pkg == "dnf":
        rc, out, _ = _run("dnf check-update --quiet 2>/dev/null | wc -l")
        count = int(out.strip()) if out.strip().isdigit() else 0
        if count > 0:
            return CheckResult("PKG-001", "Packages", "Pending Updates", Severity.HIGH,
                "FAIL", f"{count} packages have available updates.",
                "sudo dnf upgrade", "Security hygiene")
        return CheckResult("PKG-001", "Packages", "Pending Updates", Severity.HIGH,
            "PASS", "System is up to date (dnf).")

    if pkg == "apt":
        _run("apt-get update -qq 2>/dev/null")
        rc, out, _ = _run("apt-get -s upgrade 2>/dev/null | grep -c '^Inst'")
        count = int(out.strip()) if out.strip().isdigit() else 0
        if count > 0:
            return CheckResult("PKG-001", "Packages", "Pending Updates", Severity.HIGH,
                "FAIL", f"{count} packages have available updates.",
                "sudo apt upgrade", "Security hygiene")
        return CheckResult("PKG-001", "Packages", "Pending Updates", Severity.HIGH,
            "PASS", "System is up to date (apt).")

    if pkg == "pacman":
        rc, out, _ = _run("checkupdates 2>/dev/null | wc -l")
        count = int(out.strip()) if out.strip().isdigit() else -1
        if count > 0:
            return CheckResult("PKG-001", "Packages", "Pending Updates", Severity.HIGH,
                "FAIL", f"{count} packages have available updates.",
                "sudo pacman -Syu", "Security hygiene")
        return CheckResult("PKG-001", "Packages", "Pending Updates", Severity.HIGH,
            "PASS", "System appears up to date (pacman).")

    return CheckResult("PKG-001", "Packages", "Pending Updates", Severity.HIGH,
        "INFO", "Could not detect package manager.", "Run system updates manually.")


# ══════════════════════════════════════════════════════════════════════
# NETWORK
# ══════════════════════════════════════════════════════════════════════

@check("Network")
def check_ipv6_disabled() -> CheckResult:
    val = _sysctl("net.ipv6.conf.all.disable_ipv6")
    if val == "1":
        return CheckResult("NET-001", "Network", "IPv6 Status", Severity.LOW,
            "INFO", "IPv6 is disabled system-wide.", "")
    return CheckResult("NET-001", "Network", "IPv6 Status", Severity.LOW,
        "INFO", "IPv6 is enabled. Ensure firewall rules also cover IPv6.",
        "Verify ip6tables / nftables rules include IPv6.")


@check("Network")
def check_source_routing() -> CheckResult:
    val = _sysctl("net.ipv4.conf.all.accept_source_route")
    if val == "0":
        return CheckResult("NET-002", "Network", "Source Routing", Severity.MEDIUM,
            "PASS", "Source routing is disabled.")
    return CheckResult("NET-002", "Network", "Source Routing", Severity.MEDIUM,
        "FAIL", "Source routing is enabled — can be used to bypass network controls.",
        "Set net.ipv4.conf.all.accept_source_route=0", "CIS 3.2.1")


@check("Network")
def check_rp_filter() -> CheckResult:
    val = _sysctl("net.ipv4.conf.all.rp_filter")
    if val in ("1", "2"):
        return CheckResult("NET-003", "Network", "Reverse Path Filtering", Severity.MEDIUM,
            "PASS", f"Reverse path filtering enabled (rp_filter={val}).")
    return CheckResult("NET-003", "Network", "Reverse Path Filtering", Severity.MEDIUM,
        "FAIL", "Reverse path filtering is disabled — IP spoofing risk.",
        "Set net.ipv4.conf.all.rp_filter=1", "CIS 3.2.7")
