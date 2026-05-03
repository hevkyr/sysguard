"""
terminal.py — Rich terminal output for audit results
"""

from __future__ import annotations
from src.auditors.engine import AuditReport, Severity, SEVERITY_ORDER


COLORS = {
    "red":    "\033[91m",
    "orange": "\033[33m",
    "yellow": "\033[93m",
    "green":  "\033[92m",
    "blue":   "\033[94m",
    "cyan":   "\033[96m",
    "white":  "\033[97m",
    "bold":   "\033[1m",
    "reset":  "\033[0m",
    "dim":    "\033[2m",
}

SEV_COLOR = {
    Severity.CRITICAL: COLORS["red"],
    Severity.HIGH:     COLORS["orange"],
    Severity.MEDIUM:   COLORS["yellow"],
    Severity.LOW:      COLORS["cyan"],
    Severity.INFO:     COLORS["blue"],
    Severity.PASS:     COLORS["green"],
}

STATUS_ICON = {
    "PASS":  "✅",
    "FAIL":  "❌",
    "WARN":  "⚠️ ",
    "INFO":  "ℹ️ ",
    "ERROR": "💥",
}


def _c(text: str, *codes: str) -> str:
    return "".join(codes) + str(text) + COLORS["reset"]


def print_report(report: AuditReport, verbose: bool = False) -> None:
    s = report.summary()
    grade_colors = {"A": COLORS["green"], "B": COLORS["green"], "C": COLORS["yellow"],
                    "D": COLORS["orange"], "F": COLORS["red"]}

    print()
    print(_c("=" * 62, COLORS["bold"]))
    print(_c("  🛡️  SYSGUARD — Linux Security Audit", COLORS["bold"], COLORS["cyan"]))
    print(_c("=" * 62, COLORS["bold"]))
    print(f"  Host    : {_c(s['hostname'], COLORS['white'])}")
    print(f"  OS      : {s['os']}")
    print(f"  Kernel  : {s['kernel']}")
    print(f"  Time    : {_c(s['timestamp'], COLORS['dim'])}")
    print()

    # Score
    grade_c = grade_colors.get(s["grade"], COLORS["white"])
    print(_c(f"  Security Score: {s['score']}/100  Grade: {s['grade']}", COLORS["bold"], grade_c))
    print()

    # Stats bar
    total = s["total_checks"]
    passed = s["passed"]
    bar_len = 40
    fill = int((passed / total) * bar_len) if total else 0
    bar = _c("█" * fill, COLORS["green"]) + _c("░" * (bar_len - fill), COLORS["dim"])
    print(f"  [{bar}] {passed}/{total} passed")
    print()

    # Severity table
    sev_rows = [
        ("CRITICAL", s["critical"], COLORS["red"]),
        ("HIGH",     s["high"],     COLORS["orange"]),
        ("MEDIUM",   s["medium"],   COLORS["yellow"]),
        ("Warnings", s["warnings"], COLORS["cyan"]),
        ("Failed",   s["failed"],   COLORS["red"]),
    ]
    for label, count, color in sev_rows:
        indicator = _c(f"  {label:<10}", COLORS["bold"])
        value = _c(str(count), color, COLORS["bold"])
        print(f"{indicator}: {value}")

    print()
    print(_c("─" * 62, COLORS["dim"]))

    # Findings
    issues = [r for r in report.results if r.is_issue]
    if not issues:
        print(_c("  ✅ No issues found! System looks good.", COLORS["green"], COLORS["bold"]))
    else:
        print(_c(f"  Issues found ({len(issues)}):", COLORS["bold"]))
        print()
        current_cat = None
        for result in issues:
            if result.category != current_cat:
                current_cat = result.category
                print(_c(f"  ── {current_cat} ─────────────────────────────", COLORS["dim"]))

            icon = STATUS_ICON.get(result.status, "?")
            sev_c = SEV_COLOR.get(result.severity, "")
            sev_str = _c(f"[{result.severity.value:<8}]", sev_c)
            print(f"  {icon} {sev_str} {_c(result.title, COLORS['bold'])}")
            print(f"       {_c(result.detail[:120], COLORS['dim'])}")
            if verbose and result.recommendation:
                print(f"       {_c('Fix:', COLORS['cyan'])} {result.recommendation[:100]}")
            print()

    print(_c("─" * 62, COLORS["dim"]))
    print()
