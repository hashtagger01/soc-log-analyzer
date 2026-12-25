from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

from .detectors import detect_auth_threats, detect_ebpf_threats, detect_http_threats
from .models import AnalysisReport
from .parsers import detect_log_type, parse_auth_log, parse_ebpf_log, parse_http_log
from .reporting import format_json, format_markdown, format_text


def analyze_file(
    log_path: str | Path,
    log_type: str = "auto",
    threshold: int = 5,
    window_seconds: int = 120,
    http_burst_threshold: int = 15,
    http_window_seconds: int = 60,
    default_year: int | None = None,
) -> AnalysisReport:
    path = Path(log_path)
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    resolved_type = detect_log_type(lines) if log_type == "auto" else log_type

    if resolved_type == "auth":
        total, events = parse_auth_log(lines, default_year=default_year)
        findings, iocs = detect_auth_threats(events, threshold=threshold, window_seconds=window_seconds)
    elif resolved_type == "http":
        total, events = parse_http_log(lines)
        findings, iocs = detect_http_threats(
            events,
            burst_threshold=http_burst_threshold,
            window_seconds=http_window_seconds,
        )
    elif resolved_type == "ebpf":
        total, events = parse_ebpf_log(lines)
        findings, iocs = detect_ebpf_threats(events)
    else:
        raise ValueError(f"Unsupported log type: {resolved_type}")

    return AnalysisReport(
        log_path=str(path),
        log_type=resolved_type,
        total_lines=total,
        parsed_events=len(events),
        findings=findings,
        iocs=iocs,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-log-analyzer",
        description="Triage Linux auth logs, HTTP access logs, and eBPF telemetry for threat indicators.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = sub.add_parser("analyze", help="Analyze a log file and generate a triage report.")
    analyze_cmd.add_argument("logfile", help="Path to the input log file")
    analyze_cmd.add_argument(
        "--type",
        choices=["auto", "auth", "http", "ebpf"],
        default="auto",
        help="Log format (default: auto)",
    )
    analyze_cmd.add_argument("--threshold", type=int, default=5, help="Failed auth burst threshold (default: 5)")
    analyze_cmd.add_argument("--window", type=int, default=120, help="Auth sliding window in seconds (default: 120)")
    analyze_cmd.add_argument(
        "--http-burst", type=int, default=15, help="HTTP 4xx burst threshold per window (default: 15)"
    )
    analyze_cmd.add_argument("--http-window", type=int, default=60, help="HTTP burst window in seconds (default: 60)")
    analyze_cmd.add_argument(
        "--format",
        choices=["text", "json", "md"],
        default="text",
        help="Report output format (default: text)",
    )
    analyze_cmd.add_argument("--out", help="Write report output to file instead of stdout")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        report = analyze_file(
            log_path=args.logfile,
            log_type=args.type,
            threshold=args.threshold,
            window_seconds=args.window,
            http_burst_threshold=args.http_burst,
            http_window_seconds=args.http_window,
        )
        if args.format == "json":
            rendered = format_json(report)
        elif args.format == "md":
            rendered = format_markdown(report)
        else:
            rendered = format_text(report)

        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
        return 0

    return 1
