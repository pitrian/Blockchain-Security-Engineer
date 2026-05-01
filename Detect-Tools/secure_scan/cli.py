"""
SecureScan CLI

Command-line interface cho Smart Contract Security Scanner
"""

import sys
import time
from pathlib import Path
from typing import List, Optional

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.syntax import Syntax

from slither import Slither
from slither.detectors.abstract_detector import DetectorClassification

from .registry import initialize_registry, DetectorRegistry
from .reporters.json_reporter import JSONReporter
from .reporters.markdown_reporter import MarkdownReporter


console = Console()


def compile_solidity(target: str) -> Slither:
    """
    Compile Solidity file/folder và trả về Slither object.

    Args:
        target: Đường dẫn file .sol hoặc thư mục

    Returns:
        Slither object

    Raises:
        Exception: Khi compile fail
    """
    path = Path(target)

    if not path.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    # Determine if single file or directory
    if path.is_file():
        if path.suffix == ".sol":
            return Slither(str(path))
        else:
            raise ValueError(f"Expected .sol file, got: {path.suffix}")
    else:
        # Look for .sol files in directory
        sol_files = list(path.rglob("*.sol"))
        if not sol_files:
            raise FileNotFoundError(f"No .sol files found in: {target}")

        # Use first .sol file or parent directory
        return Slither(str(sol_files[0].parent))


def run_detectors(
    slither: Slither,
    detector_classes: List[type],
) -> List:
    """
    Chạy các detectors và thu thập kết quả.

    Args:
        slither: Slither object
        detector_classes: List các detector classes

    Returns:
        Danh sách findings
    """
    results = []

    # Run each detector
    for detector_class in detector_classes:
        try:
            detector = detector_class(slither.compilation_units[0], slither, None)
            findings = detector.detect()
            results.extend(findings)
        except Exception as e:
            console.print(f"[yellow]Warning: Detector {detector_class.ARGUMENT} failed: {e}[/yellow]")

    return results


def print_findings_table(findings: List) -> None:
    """
    In bảng findings ra terminal sử dụng rich.

    Args:
        findings: Danh sách findings
    """
    if not findings:
        console.print(Panel(
            "[green]✓ No vulnerabilities found![/green]",
            title="Scan Complete",
            border_style="green",
        ))
        return

    # Create table
    table = Table(
        title="Security Scan Results",
        show_header=True,
        header_style="bold magenta",
    )

    table.add_column("Severity", style="bold", width=12)
    table.add_column("Detector", width=25)
    table.add_column("Contract", width=20)
    table.add_column("Line", justify="right", width=6)

    # Parse and add rows
    for finding in findings:
        severity = "UNKNOWN"
        detector = "unknown"
        contract = ""
        line = 0

        try:
            severity = getattr(finding, "impact", "UNKNOWN")
            detector = getattr(finding, "check", "unknown")

            if hasattr(finding, "contract") and finding.contract:
                contract = finding.contract.name

            source_mapping = getattr(finding, "source_mapping", {})
            if source_mapping and source_mapping.get("lines"):
                line = source_mapping["lines"][0].get("start", 0)
        except:
            pass

        # Color by severity
        if severity == "HIGH":
            severity_style = "bold red"
        elif severity == "MEDIUM":
            severity_style = "bold yellow"
        elif severity == "LOW":
            severity_style = "bold green"
        else:
            severity_style = "bold blue"

        table.add_row(
            f"[{severity_style}]{severity}[/{severity_style}]",
            detector,
            contract,
            str(line),
        )

    console.print(table)


def print_summary(findings: List) -> None:
    """
    In tổng kết số lượng findings theo severity.

    Args:
        findings: Danh sách findings
    """
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0, "OPTIMIZATION": 0}

    for finding in findings:
        severity = getattr(finding, "impact", "UNKNOWN")
        if severity in counts:
            counts[severity] += 1

    console.print()
    console.print("[bold]Summary:[/bold]")
    console.print(f"  🔴 High: {counts['HIGH']}")
    console.print(f"  🟡 Medium: {counts['MEDIUM']}")
    console.print(f"  🟢 Low: {counts['LOW']}")
    console.print(f"  🔵 Informational: {counts['INFORMATIONAL']}")
    console.print(f"  ⚪ Optimization: {counts['OPTIMIZATION']}")
    console.print(f"  [bold]Total: {len(findings)}[/bold]")


@click.group()
@click.version_option(version="0.1.0")
def cli():
    """SecureScan - Smart Contract Security Scanner"""
    pass


@cli.command()
@click.argument("target", type=str)
@click.option(
    "--detect",
    "-d",
    default="all",
    help="Comma-separated list of detectors to run (default: all)",
)
@click.option(
    "--exclude",
    "-e",
    default="",
    help="Comma-separated list of detectors to exclude",
)
@click.option(
    "--output",
    "-o",
    type=click.Choice(["terminal", "json", "markdown"]),
    default="terminal",
    help="Output format",
)
@click.option(
    "--output-file",
    type=str,
    default=None,
    help="Output file path (for json/markdown)",
)
@click.option(
    "--severity",
    type=click.Choice(["all", "high", "medium", "low"]),
    default="all",
    help="Filter by severity",
)
def scan(target, detect, exclude, output, output_file, severity):
    """
    Scan a Solidity file or directory for security vulnerabilities.
    """
    console.print(f"[bold]SecureScan v0.1.0[/bold]")
    console.print(f"Target: {target}")
    console.print()

    try:
        # Initialize registry
        registry = initialize_registry("detectors")

        # Get detector classes
        if detect == "all":
            detector_classes = list(registry.get_all_detectors().values())
        else:
            detector_names = [d.strip() for d in detect.split(",")]
            detector_classes = []
            for name in detector_names:
                dc = registry.get(name)
                if dc:
                    detector_classes.append(dc)
                else:
                    console.print(f"[yellow]Warning: Unknown detector: {name}[/yellow]")

        # Exclude detectors
        if exclude:
            exclude_names = [e.strip() for e in exclude.split(",")]
            detector_classes = [d for d in detector_classes if d.ARGUMENT not in exclude_names]

        if not detector_classes:
            console.print("[red]Error: No detectors to run![/red]")
            sys.exit(1)

        console.print(f"Running {len(detector_classes)} detectors...")

        # Compile
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            progress.add_task("Compiling Solidity...", total=None)
            slither = compile_solidity(target)

        console.print(f"✓ Compiled {len(slither.contracts_derived)} contracts")

        # Run detectors
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            progress.add_task("Running detectors...", total=None)
            findings = run_detectors(slither, detector_classes)

        # Filter by severity
        if severity != "all":
            severity_map = {
                "high": "HIGH",
                "medium": "MEDIUM",
                "low": "LOW",
            }
            target_severity = severity_map.get(severity, "HIGH")
            findings = [f for f in findings if getattr(f, "impact", "") == target_severity]

        # Output
        if output == "terminal":
            print_findings_table(findings)
            print_summary(findings)
        elif output == "json":
            reporter = JSONReporter(findings)
            if output_file:
                reporter.write(output_file)
                console.print(f"✓ Results written to: {output_file}")
            else:
                console.print(reporter.to_string())
        elif output == "markdown":
            files_scanned = [str(target)]
            reporter = MarkdownReporter(findings)
            if output_file:
                reporter.write(output_file, files_scanned=files_scanned)
                console.print(f"✓ Results written to: {output_file}")
            else:
                console.print(reporter.generate(files_scanned=files_scanned))

    except Exception as e:
        console.print(f"[red]Error: {str(e)}[/red]")
        sys.exit(1)


@cli.command()
def list():
    """List all available detectors."""
    registry = initialize_registry("detectors")
    detectors = registry.get_all_detectors()

    if not detectors:
        console.print("[yellow]No detectors found![/yellow]")
        return

    table = Table(title="Available Detectors", show_header=True)
    table.add_column("Argument", style="cyan")
    table.add_column("Impact")
    table.add_column("Confidence")

    for arg, detector_class in detectors.items():
        impact = getattr(detector_class, "IMPACT", "UNKNOWN")
        confidence = getattr(detector_class, "CONFIDENCE", "UNKNOWN")
        table.add_row(arg, str(impact).split(".")[-1], str(confidence).split(".")[-1])

    console.print(table)


def main():
    """Entry point"""
    cli()


if __name__ == "__main__":
    main()