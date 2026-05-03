"""
engine.py — Core audit engine: collects checks, runs them, aggregates results
"""

from __future__ import annotations
import platform
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Callable, Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"
    PASS     = "PASS"


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
    Severity.PASS: 5,
}

SEVERITY_COLORS = {
    Severity.CRITICAL: "FF0000",
    Severity.HIGH:     "FF6600",
    Severity.MEDIUM:   "FFAA00",
    Severity.LOW:      "FFD700",
    Severity.INFO:     "4472C4",
    Severity.PASS:     "70AD47",
}


@dataclass
class CheckResult:
    check_id: str
    category: str
    title: str
    severity: Severity
    status: str           # 'PASS' | 'FAIL' | 'WARN' | 'INFO' | 'ERROR'
    detail: str
    recommendation: str = ""
    reference: str = ""   # CIS Benchmark / CVE / man page ref

    @property
    def is_issue(self) -> bool:
        return self.status in ("FAIL", "WARN", "ERROR")


@dataclass
class AuditReport:
    hostname: str
    os_info: str
    kernel: str
    timestamp: str
    results: list[CheckResult] = field(default_factory=list)

    @property
    def score(self) -> int:
        """Security score 0–100."""
        if not self.results:
            return 0
        passed = sum(1 for r in self.results if r.status == "PASS")
        total = sum(1 for r in self.results if r.status != "INFO")
        return round((passed / total) * 100) if total else 100

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90: return "A"
        if s >= 75: return "B"
        if s >= 60: return "C"
        if s >= 40: return "D"
        return "F"

    def by_severity(self, sev: Severity) -> list[CheckResult]:
        return [r for r in self.results if r.severity == sev and r.is_issue]

    def by_category(self) -> dict[str, list[CheckResult]]:
        cats: dict[str, list[CheckResult]] = {}
        for r in self.results:
            cats.setdefault(r.category, []).append(r)
        return cats

    def summary(self) -> dict:
        return {
            "hostname": self.hostname,
            "os": self.os_info,
            "kernel": self.kernel,
            "timestamp": self.timestamp,
            "score": self.score,
            "grade": self.grade,
            "total_checks": len(self.results),
            "passed": sum(1 for r in self.results if r.status == "PASS"),
            "failed": sum(1 for r in self.results if r.status == "FAIL"),
            "warnings": sum(1 for r in self.results if r.status == "WARN"),
            "critical": len(self.by_severity(Severity.CRITICAL)),
            "high": len(self.by_severity(Severity.HIGH)),
            "medium": len(self.by_severity(Severity.MEDIUM)),
        }


# ------------------------------------------------------------------ #
# Check registry
# ------------------------------------------------------------------ #

CheckFunc = Callable[[], CheckResult]
_REGISTRY: list[tuple[str, CheckFunc]] = []


def check(category: str):
    """Decorator to register an audit check function."""
    def decorator(fn: CheckFunc) -> CheckFunc:
        _REGISTRY.append((category, fn))
        return fn
    return decorator


def _run(cmd: str, shell: bool = True) -> tuple[int, str, str]:
    """Run shell command, return (returncode, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=10
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def _file_contains(path: str, pattern: str) -> bool:
    rc, out, _ = _run(f"grep -qE '{pattern}' '{path}' 2>/dev/null && echo yes")
    return out == "yes"


def _file_readable(path: str) -> bool:
    import os
    return os.path.isfile(path) and os.access(path, os.R_OK)


class AuditEngine:
    def run(self) -> AuditReport:
        hostname = platform.node()
        os_info = self._os_info()
        kernel = platform.release()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        results: list[CheckResult] = []
        for category, fn in _REGISTRY:
            try:
                result = fn()
                results.append(result)
            except Exception as e:
                results.append(CheckResult(
                    check_id=fn.__name__,
                    category=category,
                    title=fn.__name__.replace("_", " ").title(),
                    severity=Severity.INFO,
                    status="ERROR",
                    detail=str(e),
                    recommendation="Check manually.",
                ))

        results.sort(key=lambda r: SEVERITY_ORDER.get(r.severity, 99))
        return AuditReport(
            hostname=hostname,
            os_info=os_info,
            kernel=kernel,
            timestamp=timestamp,
            results=results,
        )

    @staticmethod
    def _os_info() -> str:
        rc, out, _ = _run("cat /etc/os-release | grep PRETTY_NAME | cut -d= -f2 | tr -d '\"'")
        return out or platform.system()
