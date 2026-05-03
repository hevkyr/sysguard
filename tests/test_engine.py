"""
tests/test_engine.py — Unit tests for audit engine and checks logic
"""

import pytest
from unittest.mock import patch
from src.auditors.engine import (
    AuditReport, AuditEngine, CheckResult, Severity,
    SEVERITY_ORDER, _run, check
)


# ------------------------------------------------------------------ #
# CheckResult tests
# ------------------------------------------------------------------ #

class TestCheckResult:
    def make(self, status="FAIL", severity=Severity.HIGH) -> CheckResult:
        return CheckResult(
            check_id="TEST-001",
            category="Test",
            title="Test Check",
            severity=severity,
            status=status,
            detail="Test detail",
            recommendation="Fix it.",
        )

    def test_is_issue_fail(self):
        assert self.make("FAIL").is_issue is True

    def test_is_issue_warn(self):
        assert self.make("WARN").is_issue is True

    def test_is_issue_pass(self):
        assert self.make("PASS").is_issue is False

    def test_is_issue_info(self):
        assert self.make("INFO").is_issue is False


# ------------------------------------------------------------------ #
# AuditReport tests
# ------------------------------------------------------------------ #

def make_report(results=None) -> AuditReport:
    return AuditReport(
        hostname="testhost",
        os_info="Fedora 40",
        kernel="6.8.0",
        timestamp="2026-05-03 00:00:00",
        results=results or [],
    )


def make_result(status="PASS", severity=Severity.HIGH, category="Test") -> CheckResult:
    return CheckResult(
        check_id="T-001",
        category=category,
        title="Check",
        severity=severity,
        status=status,
        detail="detail",
    )


class TestAuditReport:
    def test_score_all_pass(self):
        r = make_report([make_result("PASS") for _ in range(10)])
        assert r.score == 100

    def test_score_all_fail(self):
        r = make_report([make_result("FAIL") for _ in range(10)])
        assert r.score == 0

    def test_score_half(self):
        results = [make_result("PASS")] * 5 + [make_result("FAIL")] * 5
        r = make_report(results)
        assert r.score == 50

    def test_grade_a(self):
        r = make_report([make_result("PASS")] * 10)
        assert r.grade == "A"

    def test_grade_f(self):
        r = make_report([make_result("FAIL")] * 10)
        assert r.grade == "F"

    def test_by_severity_filters_correctly(self):
        results = [
            make_result("FAIL", Severity.CRITICAL),
            make_result("FAIL", Severity.HIGH),
            make_result("PASS", Severity.CRITICAL),
        ]
        r = make_report(results)
        crit_issues = r.by_severity(Severity.CRITICAL)
        assert len(crit_issues) == 1  # PASS not counted

    def test_by_category_grouping(self):
        results = [
            make_result(category="SSH"),
            make_result(category="SSH"),
            make_result(category="Kernel"),
        ]
        r = make_report(results)
        cats = r.by_category()
        assert "SSH" in cats
        assert len(cats["SSH"]) == 2
        assert len(cats["Kernel"]) == 1

    def test_summary_keys(self):
        r = make_report([make_result("PASS"), make_result("FAIL")])
        s = r.summary()
        for key in ["hostname", "score", "grade", "total_checks", "passed", "failed"]:
            assert key in s

    def test_empty_report_score(self):
        r = make_report([])
        assert r.score == 0


# ------------------------------------------------------------------ #
# Severity ordering
# ------------------------------------------------------------------ #

class TestSeverityOrder:
    def test_critical_is_first(self):
        assert SEVERITY_ORDER[Severity.CRITICAL] < SEVERITY_ORDER[Severity.HIGH]
        assert SEVERITY_ORDER[Severity.HIGH] < SEVERITY_ORDER[Severity.MEDIUM]
        assert SEVERITY_ORDER[Severity.MEDIUM] < SEVERITY_ORDER[Severity.LOW]

    def test_pass_is_last(self):
        assert SEVERITY_ORDER[Severity.PASS] > SEVERITY_ORDER[Severity.LOW]


# ------------------------------------------------------------------ #
# Shell runner
# ------------------------------------------------------------------ #

class TestRun:
    def test_echo_command(self):
        rc, out, err = _run("echo hello")
        assert rc == 0
        assert out == "hello"

    def test_failing_command(self):
        rc, out, err = _run("false")
        assert rc != 0

    def test_nonexistent_command(self):
        rc, out, err = _run("command_that_does_not_exist_xyz 2>/dev/null")
        assert rc != 0


# ------------------------------------------------------------------ #
# Check decorator / registry
# ------------------------------------------------------------------ #

class TestCheckDecorator:
    def test_registered_check_runs(self):
        results = []

        @check("TestCategory")
        def my_test_check() -> CheckResult:
            return CheckResult(
                check_id="MOCK-001",
                category="TestCategory",
                title="Mock Check",
                severity=Severity.INFO,
                status="PASS",
                detail="Mock passed.",
            )

        result = my_test_check()
        assert result.status == "PASS"
        assert result.check_id == "MOCK-001"


# ------------------------------------------------------------------ #
# Integration — AuditEngine runs without crash
# ------------------------------------------------------------------ #

class TestAuditEngine:
    def test_engine_runs(self):
        """Engine must complete without raising exceptions."""
        import src.auditors.checks  # noqa: F401
        engine = AuditEngine()
        report = engine.run()
        assert isinstance(report, AuditReport)
        assert report.hostname != ""
        assert len(report.results) > 0

    def test_results_have_required_fields(self):
        import src.auditors.checks  # noqa: F401
        engine = AuditEngine()
        report = engine.run()
        for r in report.results:
            assert r.check_id
            assert r.category
            assert r.title
            assert r.severity in Severity.__members__.values()
            assert r.status in ("PASS", "FAIL", "WARN", "INFO", "ERROR")
