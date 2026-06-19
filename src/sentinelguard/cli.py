from __future__ import annotations

import argparse

from sentinelguard import __version__
from sentinelguard.reporter import print_summary, save_report
from sentinelguard.scanner import scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelguard",
        description="Read-only defensive checks for signs of device compromise.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Run a device scan and write a JSON report.")
    scan_parser.add_argument("--output", default="reports/latest-report.json", help="Report output path.")
    scan_parser.add_argument("--baseline", help="Optional baseline JSON to compare against.")

    baseline_parser = subparsers.add_parser("baseline", help="Create a trusted baseline report.")
    baseline_parser.add_argument("--output", default="reports/baseline.json", help="Baseline output path.")

    summary_parser = subparsers.add_parser("summary", help="Print a short report summary.")
    summary_parser.add_argument("report", help="Path to a SentinelGuard JSON report.")

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        report = scan(args.baseline)
        save_report(report, args.output)
        print(f"Report written to {args.output}")
        print(f"Findings: {len(report.findings)}")
        return

    if args.command == "baseline":
        report = scan()
        save_report(report, args.output)
        print(f"Baseline written to {args.output}")
        return

    if args.command == "summary":
        print(print_summary(args.report))
        return

    parser.error("Unknown command")
