"""
excel_reporter.py — Generates a professional Excel audit report with openpyxl
"""

from __future__ import annotations
from pathlib import Path
from datetime import datetime
from openpyxl import Workbook
from openpyxl.styles import (
    Font, PatternFill, Alignment, Border, Side, GradientFill
)
from openpyxl.utils import get_column_letter
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.chart.series import DataPoint

from src.auditors.engine import AuditReport, Severity, SEVERITY_COLORS


# ------------------------------------------------------------------ #
# Style helpers
# ------------------------------------------------------------------ #

def _fill(hex_color: str) -> PatternFill:
    return PatternFill("solid", start_color=hex_color, end_color=hex_color)

def _font(bold=False, size=11, color="000000", italic=False) -> Font:
    return Font(bold=bold, size=size, color=color, italic=italic, name="Arial")

def _border_thin() -> Border:
    s = Side(style="thin", color="D0D0D0")
    return Border(left=s, right=s, top=s, bottom=s)

def _center() -> Alignment:
    return Alignment(horizontal="center", vertical="center", wrap_text=True)

def _left() -> Alignment:
    return Alignment(horizontal="left", vertical="center", wrap_text=True)

STATUS_FILL = {
    "PASS":  "E2EFDA",
    "FAIL":  "FFDCE1",
    "WARN":  "FFF2CC",
    "INFO":  "DAE8FC",
    "ERROR": "F4CCCC",
}

SEVERITY_BG = {
    Severity.CRITICAL: "FF0000",
    Severity.HIGH:     "FF6600",
    Severity.MEDIUM:   "FFAA00",
    Severity.LOW:      "FFD700",
    Severity.INFO:     "4472C4",
    Severity.PASS:     "70AD47",
}

HEADER_BG    = "1F3864"
SUBHEADER_BG = "2E75B6"
ALT_ROW_BG   = "F5F5F5"


class ExcelReporter:
    def __init__(self, report: AuditReport):
        self.report = report
        self.wb = Workbook()
        self.wb.remove(self.wb.active)

    def generate(self, output_path: str | Path) -> Path:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        self._sheet_summary()
        self._sheet_findings()
        self._sheet_by_category()
        self._sheet_hardening_guide()

        self.wb.save(str(output_path))
        return output_path

    # ------------------------------------------------------------------ #
    # Sheet 1 — Executive Summary
    # ------------------------------------------------------------------ #

    def _sheet_summary(self):
        ws = self.wb.create_sheet("📊 Summary")
        ws.sheet_view.showGridLines = False
        ws.column_dimensions["A"].width = 28
        ws.column_dimensions["B"].width = 42
        ws.column_dimensions["C"].width = 18
        ws.column_dimensions["D"].width = 18

        r = self.report
        s = r.summary()

        # Title block
        ws.merge_cells("A1:D1")
        ws["A1"] = "🛡️  SYSGUARD — Linux Security Audit Report"
        ws["A1"].font = _font(bold=True, size=16, color="FFFFFF")
        ws["A1"].fill = _fill(HEADER_BG)
        ws["A1"].alignment = _center()
        ws.row_dimensions[1].height = 36

        ws.merge_cells("A2:D2")
        ws["A2"] = f"Generated: {r.timestamp}  |  Host: {r.hostname}  |  OS: {r.os_info}  |  Kernel: {r.kernel}"
        ws["A2"].font = _font(size=10, color="FFFFFF", italic=True)
        ws["A2"].fill = _fill(SUBHEADER_BG)
        ws["A2"].alignment = _center()
        ws.row_dimensions[2].height = 20

        # Score card
        ws.merge_cells("A4:B6")
        grade = s["grade"]
        score = s["score"]
        ws["A4"] = f"Security Score\n{score}/100\nGrade: {grade}"
        grade_colors = {"A": "70AD47", "B": "92D050", "C": "FFC000", "D": "FF6600", "F": "FF0000"}
        ws["A4"].font = Font(bold=True, size=20, color=grade_colors.get(grade, "000000"), name="Arial")
        ws["A4"].fill = _fill("F2F2F2")
        ws["A4"].alignment = _center()
        ws["A4"].border = _border_thin()

        # KPI boxes
        kpis = [
            ("Total Checks", s["total_checks"], "4472C4"),
            ("Passed ✅",    s["passed"],        "70AD47"),
            ("Failed ❌",    s["failed"],         "FF0000"),
            ("Warnings ⚠️",  s["warnings"],       "FFAA00"),
            ("Critical 🔴",  s["critical"],       "C00000"),
            ("High 🟠",      s["high"],           "FF6600"),
            ("Medium 🟡",    s["medium"],         "FFC000"),
        ]

        ws.row_dimensions[4].height = 26
        ws.row_dimensions[5].height = 26
        ws.row_dimensions[6].height = 26

        for i, (label, value, color) in enumerate(kpis):
            row = 8 + i
            ws.row_dimensions[row].height = 22
            ws[f"A{row}"] = label
            ws[f"A{row}"].font = _font(bold=True, size=11)
            ws[f"A{row}"].fill = _fill("F2F2F2")
            ws[f"A{row}"].border = _border_thin()
            ws[f"A{row}"].alignment = _left()

            ws[f"B{row}"] = value
            ws[f"B{row}"].font = Font(bold=True, size=14, color=color, name="Arial")
            ws[f"B{row}"].fill = _fill("FFFFFF")
            ws[f"B{row}"].border = _border_thin()
            ws[f"B{row}"].alignment = _center()

        # Severity breakdown header
        row_sev = 8 + len(kpis) + 2
        ws.merge_cells(f"A{row_sev}:D{row_sev}")
        ws[f"A{row_sev}"] = "Findings by Severity"
        ws[f"A{row_sev}"].font = _font(bold=True, size=12, color="FFFFFF")
        ws[f"A{row_sev}"].fill = _fill(SUBHEADER_BG)
        ws[f"A{row_sev}"].alignment = _center()

        headers = ["Severity", "Issues", "Description"]
        for ci, h in enumerate(headers, 1):
            c = get_column_letter(ci)
            ws[f"{c}{row_sev + 1}"] = h
            ws[f"{c}{row_sev + 1}"].font = _font(bold=True, color="FFFFFF")
            ws[f"{c}{row_sev + 1}"].fill = _fill("2E75B6")
            ws[f"{c}{row_sev + 1}"].alignment = _center()

        sev_rows = [
            (Severity.CRITICAL, len(r.by_severity(Severity.CRITICAL)), "Immediate action required"),
            (Severity.HIGH,     len(r.by_severity(Severity.HIGH)),     "Address within 24–48 hours"),
            (Severity.MEDIUM,   len(r.by_severity(Severity.MEDIUM)),   "Address within 1–2 weeks"),
            (Severity.LOW,      len(r.by_severity(Severity.LOW)),      "Address within a month"),
        ]
        for i, (sev, count, desc) in enumerate(sev_rows):
            row = row_sev + 2 + i
            bg = SEVERITY_BG[sev]
            ws[f"A{row}"] = sev.value
            ws[f"A{row}"].font = _font(bold=True, color="FFFFFF")
            ws[f"A{row}"].fill = _fill(bg)
            ws[f"A{row}"].alignment = _center()
            ws[f"A{row}"].border = _border_thin()

            ws[f"B{row}"] = count
            ws[f"B{row}"].font = _font(bold=True)
            ws[f"B{row}"].fill = _fill(ALT_ROW_BG if i % 2 else "FFFFFF")
            ws[f"B{row}"].alignment = _center()
            ws[f"B{row}"].border = _border_thin()

            ws[f"C{row}"] = desc
            ws[f"C{row}"].font = _font()
            ws[f"C{row}"].fill = _fill(ALT_ROW_BG if i % 2 else "FFFFFF")
            ws[f"C{row}"].alignment = _left()
            ws[f"C{row}"].border = _border_thin()

    # ------------------------------------------------------------------ #
    # Sheet 2 — All Findings
    # ------------------------------------------------------------------ #

    def _sheet_findings(self):
        ws = self.wb.create_sheet("🔍 Findings")
        ws.sheet_view.showGridLines = False
        ws.freeze_panes = "A3"

        col_widths = [10, 20, 10, 12, 8, 45, 45, 20]
        col_names  = ["ID", "Category", "Severity", "Status", "Check", "Detail", "Recommendation", "Reference"]
        for i, (w, n) in enumerate(zip(col_widths, col_names), 1):
            col = get_column_letter(i)
            ws.column_dimensions[col].width = w

        # Title row
        ws.merge_cells(f"A1:{get_column_letter(len(col_names))}1")
        ws["A1"] = "🔍 Detailed Security Findings"
        ws["A1"].font = _font(bold=True, size=14, color="FFFFFF")
        ws["A1"].fill = _fill(HEADER_BG)
        ws["A1"].alignment = _center()
        ws.row_dimensions[1].height = 28

        # Header row
        for ci, name in enumerate(col_names, 1):
            cell = ws.cell(row=2, column=ci, value=name)
            cell.font = _font(bold=True, color="FFFFFF")
            cell.fill = _fill(SUBHEADER_BG)
            cell.alignment = _center()
            cell.border = _border_thin()
        ws.row_dimensions[2].height = 22

        # Data rows
        for i, result in enumerate(self.report.results):
            row = i + 3
            ws.row_dimensions[row].height = 50
            bg = STATUS_FILL.get(result.status, "FFFFFF")
            alt = ALT_ROW_BG if i % 2 else "FFFFFF"

            values = [
                result.check_id,
                result.category,
                result.severity.value,
                result.status,
                result.title,
                result.detail,
                result.recommendation,
                result.reference,
            ]
            for ci, val in enumerate(values, 1):
                cell = ws.cell(row=row, column=ci, value=val)
                cell.border = _border_thin()
                cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)

                if ci == 3:  # Severity column
                    sev_bg = SEVERITY_BG.get(result.severity, "CCCCCC")
                    cell.fill = _fill(sev_bg)
                    cell.font = _font(bold=True, color="FFFFFF", size=10)
                    cell.alignment = _center()
                elif ci == 4:  # Status column
                    cell.fill = _fill(STATUS_FILL.get(result.status, alt))
                    cell.font = _font(bold=True, size=10)
                    cell.alignment = _center()
                else:
                    cell.fill = _fill(alt)
                    cell.font = _font(size=10)

        # Auto-filter
        ws.auto_filter.ref = f"A2:{get_column_letter(len(col_names))}{len(self.report.results) + 2}"

    # ------------------------------------------------------------------ #
    # Sheet 3 — By Category
    # ------------------------------------------------------------------ #

    def _sheet_by_category(self):
        ws = self.wb.create_sheet("📂 By Category")
        ws.sheet_view.showGridLines = False
        ws.column_dimensions["A"].width = 20
        ws.column_dimensions["B"].width = 10
        ws.column_dimensions["C"].width = 10
        ws.column_dimensions["D"].width = 10
        ws.column_dimensions["E"].width = 14

        ws.merge_cells("A1:E1")
        ws["A1"] = "Results by Category"
        ws["A1"].font = _font(bold=True, size=13, color="FFFFFF")
        ws["A1"].fill = _fill(HEADER_BG)
        ws["A1"].alignment = _center()
        ws.row_dimensions[1].height = 28

        headers = ["Category", "Total", "Pass", "Fail/Warn", "Pass Rate"]
        for ci, h in enumerate(headers, 1):
            cell = ws.cell(row=2, column=ci, value=h)
            cell.font = _font(bold=True, color="FFFFFF")
            cell.fill = _fill(SUBHEADER_BG)
            cell.alignment = _center()
            cell.border = _border_thin()

        cats = self.report.by_category()
        for i, (cat, results) in enumerate(sorted(cats.items())):
            row = i + 3
            total  = len(results)
            passed = sum(1 for r in results if r.status == "PASS")
            failed = total - passed
            rate   = f"=C{row}/B{row}" if total > 0 else "-"

            vals = [cat, total, passed, failed, rate]
            for ci, val in enumerate(vals, 1):
                cell = ws.cell(row=row, column=ci, value=val)
                cell.border = _border_thin()
                cell.alignment = _center()
                cell.font = _font(size=11)
                cell.fill = _fill(ALT_ROW_BG if i % 2 else "FFFFFF")
                if ci == 5 and total > 0:
                    cell.number_format = "0%"
                    cell.font = _font(bold=True, size=11)

    # ------------------------------------------------------------------ #
    # Sheet 4 — Hardening Guide
    # ------------------------------------------------------------------ #

    def _sheet_hardening_guide(self):
        ws = self.wb.create_sheet("🔧 Hardening Guide")
        ws.sheet_view.showGridLines = False
        ws.column_dimensions["A"].width = 14
        ws.column_dimensions["B"].width = 35
        ws.column_dimensions["C"].width = 55
        ws.column_dimensions["D"].width = 20

        ws.merge_cells("A1:D1")
        ws["A1"] = "🔧 Hardening Recommendations — Issues Only"
        ws["A1"].font = _font(bold=True, size=13, color="FFFFFF")
        ws["A1"].fill = _fill(HEADER_BG)
        ws["A1"].alignment = _center()
        ws.row_dimensions[1].height = 28

        headers = ["Severity", "Check", "Recommendation", "Reference"]
        for ci, h in enumerate(headers, 1):
            cell = ws.cell(row=2, column=ci, value=h)
            cell.font = _font(bold=True, color="FFFFFF")
            cell.fill = _fill(SUBHEADER_BG)
            cell.alignment = _center()
            cell.border = _border_thin()

        issues = [r for r in self.report.results if r.is_issue and r.recommendation]
        # Sort by severity
        from src.auditors.engine import SEVERITY_ORDER
        issues.sort(key=lambda r: SEVERITY_ORDER.get(r.severity, 99))

        for i, result in enumerate(issues):
            row = i + 3
            ws.row_dimensions[row].height = 48
            sev_bg = SEVERITY_BG.get(result.severity, "CCCCCC")
            alt = ALT_ROW_BG if i % 2 else "FFFFFF"

            cell = ws.cell(row=row, column=1, value=result.severity.value)
            cell.fill = _fill(sev_bg)
            cell.font = _font(bold=True, color="FFFFFF", size=10)
            cell.alignment = _center()
            cell.border = _border_thin()

            for ci, val in enumerate([result.title, result.recommendation, result.reference], 2):
                c = ws.cell(row=row, column=ci, value=val)
                c.fill = _fill(alt)
                c.font = _font(size=10)
                c.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
                c.border = _border_thin()
