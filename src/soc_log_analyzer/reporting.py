from __future__ import annotations

import json

from .models import AnalysisReport, Severity

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def sort_findings(report: AnalysisReport) -> None:
    report.findings.sort(key=lambda f: (_SEVERITY_ORDER[f.severity], -f.evidence_count, f.rule_id))


def format_text(report: AnalysisReport) -> str:
    sort_findings(report)
    counts = report.severity_counts()
    lines = [
        f"SOC Log Triage Report: {report.log_path}",
        f"Log Type: {report.log_type} | Lines: {report.total_lines} | Parsed Events: {report.parsed_events}",
        (
            "Findings Summary: "
            f"CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} "
            f"MEDIUM={counts['MEDIUM']} LOW={counts['LOW']}"
        ),
        "-" * 72,
    ]

    if not report.findings:
        lines.append("No threat indicators triggered under current thresholds.")
    else:
        for f in report.findings:
            lines.append(
                f"[{f.severity.value}] {f.rule_id} ({f.mitre_technique}) | {f.title} | Source: {f.source}"
            )
            lines.append(f"  {f.summary}")
            for sample in f.samples:
                lines.append(f"  sample: {sample}")

    if any(report.iocs.values()):
        lines.append("-" * 72)
        lines.append("Extracted IOCs:")
        for key, vals in report.iocs.items():
            if vals:
                lines.append(f"  {key}: {', '.join(vals)}")

    return "\n".join(lines)


def format_json(report: AnalysisReport) -> str:
    sort_findings(report)
    return json.dumps(report.to_dict(), indent=2)


def format_markdown(report: AnalysisReport) -> str:
    sort_findings(report)
    counts = report.severity_counts()
    lines = [
        "# SOC Log Triage Report",
        "",
        f"- **Target File:** `{report.log_path}`",
        f"- **Detected Type:** `{report.log_type}`",
        f"- **Lines / Parsed Events:** {report.total_lines} / {report.parsed_events}",
        (
            f"- **Severity Breakdown:** CRITICAL `{counts['CRITICAL']}` | "
            f"HIGH `{counts['HIGH']}` | MEDIUM `{counts['MEDIUM']}` | LOW `{counts['LOW']}`"
        ),
        "",
        "## Findings",
        "",
    ]

    if not report.findings:
        lines.append("No threat indicators triggered under current thresholds.")
    else:
        lines.extend(
            [
                "| Severity | Rule | MITRE | Source | Hits | Summary |",
                "| :--- | :--- | :--- | :--- | :---: | :--- |",
            ]
        )
        for f in report.findings:
            safe_summary = f.summary.replace("|", "\\|")
            lines.append(
                f"| {f.severity.value} | `{f.rule_id}` | `{f.mitre_technique}` | `{f.source}` | {f.evidence_count} | {safe_summary} |"
            )

    if any(report.iocs.values()):
        lines.extend(["", "## Extracted IOCs", ""])
        for key, vals in report.iocs.items():
            if vals:
                lines.append(f"- **{key}:** {', '.join(f'`{v}`' for v in vals)}")

    return "\n".join(lines) + "\n"
