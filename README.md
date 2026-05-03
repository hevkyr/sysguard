# 🛡️ sysguard

**Linux security auditor — checks, scores and hardens your system**

🐍 Python · 🐧 Linux · 🔐 Security · 📊 Excel

---

## 📖 About

`sysguard` is a Python CLI tool that audits the security posture of a Linux machine — Arch, Fedora, Debian, Ubuntu — and produces a scored report both in the terminal and as a professional **Excel spreadsheet**.

The project:

- Runs **25+ security checks** across 7 categories
- Assigns a **score (0–100) and grade (A–F)** to the system
- Maps findings to **CIS Benchmark** references
- Outputs a 4-sheet **Excel report** with color-coded findings, hardening guide, and per-category breakdown
- Exports to **JSON** for further scripting
- Supports a **CI mode** (`--fail-on-critical`) that exits with code 1 on critical findings

Built specifically for Arch / Fedora with zero mandatory external API calls — just your own system.

---

## ✨ Features

- 🔐 25+ automated security checks
- 📊 Professional Excel report (4 sheets: Summary, Findings, By Category, Hardening Guide)
- 🎯 Score + grade system (A–F)
- 🗂️ CIS Benchmark references per finding
- 🔍 Filter by category or severity
- 🤖 CI-friendly (`--fail-on-critical` exit code)
- 📄 JSON export for scripting / dashboards
- 🐧 Works on Arch, Fedora, Debian, Ubuntu

---

## 📋 Checks Covered

| Category | Checks |
|---|---|
| **Users & Auth** | Empty passwords · UID 0 accounts · Root SSH login · NOPASSWD sudo · Password max age |
| **SSH** | Root login · Password auth · Default port · MaxAuthTries · Protocol version |
| **Firewall** | Active firewall (UFW/firewalld/nftables) · Risky open ports |
| **Kernel** | ASLR · IP forwarding · ICMP redirects · SysRq · SUID core dumps |
| **Filesystem** | World-writable files · /etc/passwd permissions · /tmp noexec |
| **Services** | Legacy services (telnet, rsh, tftp...) · Crontab permissions |
| **Packages** | Pending security updates (dnf / apt / pacman) |
| **Network** | Source routing · Reverse path filtering · IPv6 status |

---

## 📁 Project Structure

```
sysguard/
├── src/
│   ├── auditors/
│   │   ├── engine.py        # Core engine, check registry, AuditReport model
│   │   └── checks.py        # All 25+ check implementations
│   ├── reporters/
│   │   ├── excel_reporter.py  # 4-sheet Excel report with openpyxl
│   │   └── terminal.py        # Color terminal output
│   └── utils/
├── tests/
│   └── test_engine.py       # Unit tests (pytest)
├── .github/
│   └── workflows/
│       └── ci.yml
├── sysguard.py              # Entry point
├── requirements.txt
└── README.md
```

---

## 🚀 Installation

Clone repository:

```bash
git clone https://github.com/hevkyr/sysguard.git
cd sysguard
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## ▶ Usage

### Run audit (terminal only)

```bash
python sysguard.py
```

Example output:

```
🔍 Running security checks...

══════════════════════════════════════════════════════════════
  🛡️  SYSGUARD — Linux Security Audit
══════════════════════════════════════════════════════════════
  Host    : thinkpad-fedora
  OS      : Fedora Linux 40
  Kernel  : 6.8.9-300.fc40.x86_64
  Time    : 2026-05-03 14:32:01

  Security Score: 76/100  Grade: B

  [████████████████████████████░░░░░░░░░░░] 19/25 passed

  CRITICAL  : 0
  HIGH      : 2
  MEDIUM    : 3
  Warnings  : 2
  Failed    : 5
```

### Generate Excel report

```bash
python sysguard.py --output reports/audit_$(date +%F).xlsx
```

Produces a 4-sheet workbook:

```
📊 Summary       — Score, grade, KPI cards, severity breakdown
🔍 Findings      — All 25 checks with color-coded status and detail
📂 By Category   — Pass rate per category (SSH, Kernel, Firewall...)
🔧 Hardening Guide — Only the failing checks with fix commands
```

### Verbose terminal output (shows fix commands)

```bash
python sysguard.py --verbose
```

Example:

```
❌ [CRITICAL ] SSH Root Login
       PermitRootLogin is set to 'yes'.
       Fix: Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd.
```

### Filter by category

```bash
python sysguard.py --category SSH --verbose
python sysguard.py --category Kernel
python sysguard.py --category Firewall
```

### Filter by minimum severity

```bash
python sysguard.py --severity HIGH
python sysguard.py --severity CRITICAL --verbose
```

### Export to JSON

```bash
python sysguard.py --json audit.json
```

Example `audit.json`:

```json
{
  "meta": {
    "hostname": "thinkpad-fedora",
    "score": 76,
    "grade": "B",
    "total_checks": 25,
    "passed": 19,
    "failed": 5,
    "critical": 0,
    "high": 2
  },
  "results": [
    {
      "id": "SSH-002",
      "category": "SSH",
      "title": "SSH Password Auth",
      "severity": "HIGH",
      "status": "WARN",
      "detail": "SSH password authentication is enabled.",
      "recommendation": "Set 'PasswordAuthentication no' and use SSH keys.",
      "reference": "CIS 5.2.12"
    }
  ]
}
```

### CI mode (exit 1 on critical findings)

```bash
python sysguard.py --fail-on-critical
echo $?  # 0 = clean, 1 = critical found
```

Combine with Excel in CI pipeline:

```bash
python sysguard.py --output audit.xlsx --json audit.json --fail-on-critical
```

---

## 📊 Excel Report Preview

| Sheet | Content |
|---|---|
| **📊 Summary** | Score card · Grade · KPI boxes · Severity table |
| **🔍 Findings** | All checks · Color by severity · Filterable · Wrap text |
| **📂 By Category** | Pass rate per category with Excel formulas |
| **🔧 Hardening Guide** | Only issues · Sorted by severity · Fix commands |

Color coding used in Findings sheet:

| Color | Meaning |
|---|---|
| 🔴 Red | CRITICAL — Immediate fix required |
| 🟠 Orange | HIGH — Fix within 24–48h |
| 🟡 Yellow | MEDIUM — Fix within 1–2 weeks |
| 🟦 Cyan | LOW — Informational |
| 🟩 Green | PASS |

---

## 🧪 Tests

```bash
pytest tests/ -v
```

With coverage:

```bash
pytest tests/ --cov=src --cov-report=term-missing
```

---

## ⚠ Notes

- Some checks (empty passwords, world-writable files) require `sudo` to run fully
- Package update checks work on **dnf** (Fedora), **apt** (Debian/Ubuntu), and **pacman** (Arch)
- Running as a regular user will still produce ~80% of all checks; privilege-sensitive checks will return `WARN`
- Findings reference [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) for Linux

---

## 🛡️ Recommended Hardening Workflow

```bash
# 1. Run audit and generate report
python sysguard.py --output audit_before.xlsx --verbose

# 2. Apply fixes based on Hardening Guide sheet

# 3. Run audit again to verify
python sysguard.py --output audit_after.xlsx

# 4. Compare scores
```

---

## 📜 License

MIT License

[🇺🇸 English](#) · [🇧🇷 Português](#sobre)

---

## 🇧🇷 Sobre

`sysguard` é uma ferramenta CLI em Python para auditar a segurança de sistemas Linux — Arch, Fedora, Debian, Ubuntu — e gerar um relatório pontuado no terminal e em **planilha Excel profissional**.

Funcionalidades principais:

- **25+ verificações** de segurança em 7 categorias
- **Score (0–100) e grade (A–F)** para o sistema
- Relatório Excel com **4 abas**: Resumo, Findings, Por Categoria, Guia de Hardening
- Referências do **CIS Benchmark** por finding
- Filtro por categoria (`--category SSH`) ou severidade (`--severity HIGH`)
- Modo CI (`--fail-on-critical`) para pipelines automatizados
- Exportação JSON para scripts e dashboards
