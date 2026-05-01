"""
JSON Reporter for SecureScan

Xuất kết quả scan ra JSON format
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


class JSONReporter:
    """
    Reporter xuất kết quả ra JSON format.
    """

    def __init__(self, results: List[Any], slither_output: Optional[Dict] = None):
        """
        Khởi tạo JSON Reporter.

        Args:
            results: Danh sách findings từ detectors
            slither_output: Raw output từ Slither (tùy chọn)
        """
        self.results = results
        self.slither_output = slither_output

    def _parse_finding(self, finding: Any) -> Dict[str, Any]:
        """
        Parse một finding thành dictionary.

        Args:
            finding: Finding object từ Slither

        Returns:
            Dictionary chứa thông tin finding
        """
        try:
            # Extract metadata from finding
            description = self._extract_description(finding)

            # Extract source locations
            source_mapping = getattr(finding, "source_mapping", {}) or {}

            # Extract contract/function info
            contract = self._extract_contract(finding)
            function = self._extract_function(finding)

            # Extract line number
            line = source_mapping.get("lines", [{}])[0].get("start", 0) if source_mapping.get("lines") else 0

            # Extract code snippet
            code = source_mapping.get("content", "")

            # Get detector info
            check = getattr(finding, "check", "")
            impact = getattr(finding, "impact", "")
            confidence = getattr(finding, "confidence", "")

            return {
                "detector": check or "unknown",
                "severity": impact or "UNKNOWN",
                "confidence": confidence or "UNKNOWN",
                "description": description,
                "contract": contract,
                "function": function,
                "line": line,
                "code_snippet": code.strip() if code else "",
                "source_mapping": source_mapping,
            }
        except Exception as e:
            return {
                "detector": "unknown",
                "severity": "UNKNOWN",
                "description": f"Error parsing finding: {str(e)}",
                "contract": "",
                "function": "",
                "line": 0,
                "code_snippet": "",
            }

    def _extract_description(self, finding: Any) -> str:
        """Extract description text từ finding"""
        try:
            # Slither findings have various attributes
            if hasattr(finding, "description"):
                return str(finding.description)
            elif hasattr(finding, "markdown_info"):
                return str(finding.markdown_info)
            return ""
        except:
            return ""

    def _extract_contract(self, finding: Any) -> str:
        """Extract contract name từ finding"""
        try:
            if hasattr(finding, "contract"):
                return finding.contract.name
            return ""
        except:
            return ""

    def _extract_function(self, finding: Any) -> str:
        """Extract function name từ finding"""
        try:
            if hasattr(finding, "function"):
                return finding.function.name
            return ""
        except:
            return ""

    def generate(self, scan_time: Optional[str] = None, files_scanned: Optional[List[str]] = None) -> Dict[str, Any]:
        """
        Generate JSON output.

        Args:
            scan_time: Thời gian scan (tự động nếu không cung cấp)
            files_scanned: Danh sách files đã scan

        Returns:
            Dictionary JSON-ready
        """
        if scan_time is None:
            scan_time = datetime.now().isoformat() + "Z"

        # Parse all findings
        parsed_findings = [self._parse_finding(f) for f in self.results]

        # Count by severity
        summary = {
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
            "total": len(parsed_findings),
        }

        for finding in parsed_findings:
            severity = finding.get("severity", "").upper()
            if severity == "HIGH":
                summary["high"] += 1
            elif severity == "MEDIUM":
                summary["medium"] += 1
            elif severity == "LOW":
                summary["low"] += 1
            else:
                summary["informational"] += 1

        output = {
            "scan_time": scan_time,
            "files_scanned": files_scanned or [],
            "findings": parsed_findings,
            "summary": summary,
            "version": "0.1.0",
        }

        return output

    def write(self, output_path: str) -> None:
        """
        Write JSON output to file.

        Args:
            output_path: Đường dẫn file output
        """
        output = self.generate()

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with open(path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)

    def to_string(self) -> str:
        """
        Convert output to JSON string.

        Returns:
            JSON string
        """
        output = self.generate()
        return json.dumps(output, indent=2, ensure_ascii=False)