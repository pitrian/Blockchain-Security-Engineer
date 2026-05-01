"""
Markdown Reporter for SecureScan

Xuất kết quả scan ra Markdown format
"""

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


class MarkdownReporter:
    """
    Reporter xuất kết quả ra Markdown format.
    """

    SEVERITY_ICONS = {
        "HIGH": "🔴",
        "MEDIUM": "🟡",
        "LOW": "🟢",
        "INFORMATIONAL": "🔵",
        "OPTIMIZATION": "⚪",
    }

    def __init__(self, results: List[Any]):
        """
        Khởi tạo Markdown Reporter.

        Args:
            results: Danh sách findings từ detectors
        """
        self.results = results

    def _parse_finding(self, finding: Any) -> Dict[str, Any]:
        """Parse một finding thành dictionary"""
        try:
            check = getattr(finding, "check", "unknown")
            impact = getattr(finding, "impact", "UNKNOWN")
            confidence = getattr(finding, "confidence", "UNKNOWN")

            description = ""
            if hasattr(finding, "description"):
                description = str(finding.description)
            elif hasattr(finding, "markdown_info"):
                description = str(finding.markdown_info)

            contract = ""
            if hasattr(finding, "contract"):
                contract = finding.contract.name

            function = ""
            if hasattr(finding, "function"):
                function = finding.function.name

            source_mapping = getattr(finding, "source_mapping", {}) or {}
            line = 0
            if source_mapping.get("lines"):
                line = source_mapping["lines"][0].get("start", 0)

            code = source_mapping.get("content", "")

            return {
                "detector": check,
                "severity": impact,
                "confidence": confidence,
                "description": description,
                "contract": contract,
                "function": function,
                "line": line,
                "code": code.strip() if code else "",
            }
        except Exception as e:
            return {
                "detector": "unknown",
                "severity": "UNKNOWN",
                "description": f"Error: {str(e)}",
                "contract": "",
                "function": "",
                "line": 0,
                "code": "",
            }

    def _severity_badge(self, severity: str) -> str:
        """Tạo badge cho severity"""
        icon = self.SEVERITY_ICONS.get(severity.upper(), "⚪")
        return f"{icon} **{severity}**"

    def _generate_summary_table(self, summary: Dict[str, int]) -> str:
        """Generate bảng tổng kết"""
        lines = [
            "## Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
            f"| 🔴 High | {summary.get('high', 0)} |",
            f"| 🟡 Medium | {summary.get('medium', 0)} |",
            f"| 🟢 Low | {summary.get('low', 0)} |",
            f"| 🔵 Informational | {summary.get('informational', 0)} |",
            f"| **Total** | **{summary.get('total', 0)}** |",
            "",
        ]
        return "\n".join(lines)

    def _generate_findings_list(self, findings: List[Dict[str, Any]]) -> str:
        """Generate danh sách findings"""
        if not findings:
            return "No vulnerabilities found. 🎉\n"

        lines = [
            "## Findings",
            "",
        ]

        for i, finding in enumerate(findings, 1):
            severity = finding.get("severity", "UNKNOWN")
            detector = finding.get("detector", "unknown")
            description = finding.get("description", "")
            contract = finding.get("contract", "")
            function = finding.get("function", "")
            line = finding.get("line", 0)
            code = finding.get("code", "")

            lines.append(f"### {i}. {self._severity_badge(severity)} - {detector}")
            lines.append("")
            lines.append(f"**Contract:** `{contract}`")
            if function:
                lines.append(f"**Function:** `{function}`")
            if line:
                lines.append(f"**Line:** {line}")
            lines.append("")
            lines.append("**Description:**")
            lines.append(f"```\n{description}\n```")
            if code:
                lines.append("")
                lines.append("**Code:**")
                lines.append(f"```solidity\n{code}\n```")
            lines.append("")
            lines.append("---")
            lines.append("")

        return "\n".join(lines)

    def generate(self, scan_time: Optional[str] = None, files_scanned: Optional[List[str]] = None) -> str:
        """
        Generate Markdown output.

        Args:
            scan_time: Thời gian scan
            files_scanned: Danh sách files đã scan

        Returns:
            Markdown string
        """
        if scan_time is None:
            scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")

        # Parse findings
        findings = [self._parse_finding(f) for f in self.results]

        # Summary
        summary = {
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
            "total": len(findings),
        }

        for f in findings:
            severity = f.get("severity", "").upper()
            if severity == "HIGH":
                summary["high"] += 1
            elif severity == "MEDIUM":
                summary["medium"] += 1
            elif severity == "LOW":
                summary["low"] += 1
            else:
                summary["informational"] += 1

        # Generate markdown
        lines = [
            "# SecureScan Security Report",
            "",
            f"**Scan Time:** {scan_time}",
            f"**Files Scanned:** {len(files_scanned or [])}",
            "",
            "---",
            "",
        ]

        lines.append(self._generate_summary_table(summary))
        lines.append("")
        lines.append(self._generate_findings_list(findings))

        return "\n".join(lines)

    def write(self, output_path: str, scan_time: Optional[str] = None, files_scanned: Optional[List[str]] = None) -> None:
        """
        Write Markdown output to file.

        Args:
            output_path: Đường dẫn file output
            scan_time: Thời gian scan
            files_scanned: Danh sách files đã scan
        """
        content = self.generate(scan_time, files_scanned)

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with open(path, "w", encoding="utf-8") as f:
            f.write(content)