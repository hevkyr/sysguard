"""
sysguard — Linux security audit tool
Usage: python -m sysguard [options]
"""

from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Import checks to register them via decorator
import src.auditors.checks  # noqa: F401

from src.auditors.engine import AuditEngine
from src.reporters.terminal import print_report


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="sysguard",
        description="🛡️ Linux security audit — checks, scores and hardens your system",
    )
    parser.add_argument(
        "--output", "-o",
        default=None,
        help="Export audit report to Excel (.xlsx). Example: --output report.xlsx",
    )
    parser.add_argument(
        "--json", "-j",
        default=None,
        help="Export audit results to JSON. Example: --json audit.json",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show fix recommendations in terminal output",
    )
    parser.add_argument(
        "--category", "-c",
        default=None,
        help="Filter results to a specific category (e.g. SSH, Firewall, Kernel)",
    )
    parser.add_argument(
        "--severity", "-s",
        default=None,
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Filter results to a minimum severity level",
    )
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit with code 1 if any CRITICAL findings exist (useful for CI)",
    )

    args = parser.parse_args()

    print("🔍 Running security checks...")
    engine = AuditEngine()
    report = engine.run()

    # Apply filters for display
    filtered = report
    if args.category:
        from src.auditors.engine import AuditReport
        filtered_results = [r for r in report.results
                           if r.category.lower() == args.category.lower()]
        filtered = AuditReport(
            hostname=report.hostname, os_info=report.os_info,
            kernel=report.kernel, timestamp=report.timestamp,
            results=filtered_results,
        )
    if args.severity:
        from src.auditors.engine import Severity, SEVERITY_ORDER, AuditReport
        min_order = SEVERITY_ORDER[Severity(args.severity)]
        filtered_results = [r for r in filtered.results
                           if SEVERITY_ORDER.get(r.severity, 99) <= min_order]
        filtered = AuditReport(
            hostname=report.hostname, os_info=report.os_info,
            kernel=report.kernel, timestamp=report.timestamp,
            results=filtered_results,
        )

    print_report(filtered, verbose=args.verbose)

    # Excel export (always uses full unfiltered report)
    if args.output:
        try:
            from src.reporters.excel_reporter import ExcelReporter
            path = ExcelReporter(report).generate(args.output)
            print(f"📊 Excel report saved: {path}")
        except ImportError:
            print("❌ openpyxl not installed. Run: pip install openpyxl")

    # JSON export
    if args.json:
        out = {
            "meta": report.summary(),
            "results": [
                {
                    "id": r.check_id,
                    "category": r.category,
                    "title": r.title,
                    "severity": r.severity.value,
                    "status": r.status,
                    "detail": r.detail,
                    "recommendation": r.recommendation,
                    "reference": r.reference,
                }
                for r in report.results
            ],
        }
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2, ensure_ascii=False)
        print(f"📄 JSON report saved: {args.json}")

    # CI mode
    if args.fail_on_critical:
        from src.auditors.engine import Severity
        criticals = report.by_severity(Severity.CRITICAL)
        if criticals:
            print(f"💥 {len(criticals)} CRITICAL finding(s) — exiting with code 1")
            sys.exit(1)


if __name__ == "__main__":
    main()
