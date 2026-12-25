from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from urllib.parse import unquote

from .models import AuthEvent, EbpfEvent, Finding, HttpEvent, Severity

_SQLI_MARKERS = (
    "union select",
    "union all select",
    "or 1=1",
    "' or '1'='1",
    "sleep(",
    "benchmark(",
    "information_schema",
    "waitfor delay",
)

_XSS_MARKERS = (
    "<script",
    "javascript:",
    "onerror=",
    "onload=",
    "<svg/onload",
)

_TRAVERSAL_MARKERS = (
    "../",
    "..\\",
    "/etc/passwd",
    "/etc/shadow",
    "/proc/self/environ",
)

_SENSITIVE_PROBES = (
    "/.env",
    "/.git/config",
    "/.git/head",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/actuator/env",
)

_SCANNER_UAS = ("sqlmap", "nikto", "wpscan", "dirbuster", "gobuster", "masscan", "zgrab", "nuclei")
_TMP_EXEC_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")
_SENSITIVE_EBPF_PATHS = ("/etc/shadow", "/proc/kcore")
_INTERACTIVE_SHELLS = {"sh", "bash", "dash", "ash", "nc", "ncat", "socat"}


def detect_auth_threats(
    events: list[AuthEvent],
    threshold: int = 5,
    window_seconds: int = 120,
) -> tuple[list[Finding], dict[str, list[str]]]:
    """Detect SSH brute-force bursts, post-failure compromises, and sudo failures."""
    findings: list[Finding] = []
    window = timedelta(seconds=window_seconds)

    failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    accepted_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    sudo_failures_by_user: dict[str, list[AuthEvent]] = defaultdict(list)

    for ev in events:
        if ev.event_kind in ("failed_login", "invalid_user") and ev.source_ip:
            failures_by_ip[ev.source_ip].append(ev)
        elif ev.event_kind == "accepted_login" and ev.source_ip:
            accepted_by_ip[ev.source_ip].append(ev)
        elif ev.event_kind == "sudo_failure":
            sudo_failures_by_user[ev.username].append(ev)

    flagged_ips: set[str] = set()
    targeted_users: set[str] = set()

    for ip, evs in failures_by_ip.items():
        sorted_evs = sorted(evs, key=lambda e: e.timestamp)
        rolling: deque[AuthEvent] = deque()
        max_burst: list[AuthEvent] = []

        for ev in sorted_evs:
            rolling.append(ev)
            while rolling and (ev.timestamp - rolling[0].timestamp) > window:
                rolling.popleft()
            if len(rolling) > len(max_burst):
                max_burst = list(rolling)

        if len(max_burst) >= threshold:
            flagged_ips.add(ip)
            users = sorted({e.username for e in sorted_evs})
            targeted_users.update(users)
            findings.append(
                Finding(
                    rule_id="AUTH-001",
                    title="SSH Brute-Force / Password Spray Detected",
                    severity=Severity.HIGH,
                    mitre_technique="T1110",
                    source=ip,
                    evidence_count=len(sorted_evs),
                    summary=(
                        f"{len(max_burst)} failed authentication attempts within {window_seconds}s "
                        f"(total {len(sorted_evs)}) targeting user(s): {', '.join(users[:5])}."
                    ),
                    samples=tuple(e.raw for e in max_burst[:3]),
                )
            )

            # Check whether the same IP later achieved a successful login
            last_fail = max_burst[0].timestamp
            later_successes = [a for a in accepted_by_ip.get(ip, []) if a.timestamp >= last_fail]
            if later_successes:
                findings.append(
                    Finding(
                        rule_id="AUTH-002",
                        title="Successful Login Following Brute-Force Burst",
                        severity=Severity.CRITICAL,
                        mitre_technique="T1078",
                        source=ip,
                        evidence_count=len(later_successes),
                        summary=(
                            f"Source IP {ip} authenticated as '{later_successes[0].username}' after "
                            f"repeated failed attempts."
                        ),
                        samples=tuple(e.raw for e in later_successes[:2]),
                    )
                )

    for user, evs in sudo_failures_by_user.items():
        if len(evs) >= 3:
            targeted_users.add(user)
            findings.append(
                Finding(
                    rule_id="AUTH-003",
                    title="Repeated Sudo Authentication Failures",
                    severity=Severity.MEDIUM,
                    mitre_technique="T1548",
                    source=user,
                    evidence_count=len(evs),
                    summary=f"{len(evs)} failed sudo privilege escalation attempts for user '{user}'.",
                    samples=tuple(e.raw for e in evs[:3]),
                )
            )

    iocs = {
        "suspicious_ips": sorted(flagged_ips),
        "targeted_users": sorted(targeted_users),
    }
    return findings, iocs


def detect_http_threats(
    events: list[HttpEvent],
    burst_threshold: int = 15,
    window_seconds: int = 60,
) -> tuple[list[Finding], dict[str, list[str]]]:
    """Detect SQLi/XSS/path traversal payloads, sensitive path probes, and 4xx scan bursts."""
    findings: list[Finding] = []
    window = timedelta(seconds=window_seconds)

    sqli_hits: dict[str, list[HttpEvent]] = defaultdict(list)
    xss_hits: dict[str, list[HttpEvent]] = defaultdict(list)
    traversal_hits: dict[str, list[HttpEvent]] = defaultdict(list)
    probe_hits: dict[str, list[HttpEvent]] = defaultdict(list)
    scanner_hits: dict[str, list[HttpEvent]] = defaultdict(list)
    err4xx_by_ip: dict[str, list[HttpEvent]] = defaultdict(list)

    suspicious_ips: set[str] = set()
    suspicious_paths: set[str] = set()

    for ev in events:
        decoded_path = unquote(unquote(ev.path)).lower()
        ua_lower = ev.user_agent.lower()

        if any(m in decoded_path for m in _SQLI_MARKERS):
            sqli_hits[ev.source_ip].append(ev)
        if any(m in decoded_path for m in _XSS_MARKERS):
            xss_hits[ev.source_ip].append(ev)
        if any(m in decoded_path for m in _TRAVERSAL_MARKERS):
            traversal_hits[ev.source_ip].append(ev)
        if any(decoded_path.startswith(p) or p in decoded_path for p in _SENSITIVE_PROBES):
            probe_hits[ev.source_ip].append(ev)
        if any(ua in ua_lower for ua in _SCANNER_UAS):
            scanner_hits[ev.source_ip].append(ev)
        if 400 <= ev.status < 500:
            err4xx_by_ip[ev.source_ip].append(ev)

    def _emit(
        rule_id: str,
        title: str,
        severity: Severity,
        mitre: str,
        bucket: dict[str, list[HttpEvent]],
        desc: str,
    ) -> None:
        for ip, evs in bucket.items():
            suspicious_ips.add(ip)
            suspicious_paths.update(e.path for e in evs[:5])
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    mitre_technique=mitre,
                    source=ip,
                    evidence_count=len(evs),
                    summary=f"{len(evs)} {desc} from {ip}.",
                    samples=tuple(e.raw for e in evs[:3]),
                )
            )

    _emit("WEB-001", "SQL Injection Payload Probe", Severity.HIGH, "T1190", sqli_hits, "SQLi-like request(s)")
    _emit("WEB-002", "Cross-Site Scripting (XSS) Probe", Severity.HIGH, "T1190", xss_hits, "XSS-like request(s)")
    _emit("WEB-003", "Path Traversal / Local File Read Attempt", Severity.HIGH, "T1190", traversal_hits, "path traversal request(s)")
    _emit("WEB-004", "Sensitive Endpoint Enumeration", Severity.MEDIUM, "T1595", probe_hits, "sensitive path probe(s)")
    _emit("WEB-005", "Automated Scanner User-Agent Detected", Severity.MEDIUM, "T1595", scanner_hits, "scanner-UA request(s)")

    for ip, evs in err4xx_by_ip.items():
        sorted_evs = sorted(evs, key=lambda e: e.timestamp)
        rolling: deque[HttpEvent] = deque()
        peak = 0
        for ev in sorted_evs:
            rolling.append(ev)
            while rolling and (ev.timestamp - rolling[0].timestamp) > window:
                rolling.popleft()
            peak = max(peak, len(rolling))
        if peak >= burst_threshold:
            suspicious_ips.add(ip)
            findings.append(
                Finding(
                    rule_id="WEB-006",
                    title="High-Rate HTTP 4xx Enumeration Burst",
                    severity=Severity.MEDIUM,
                    mitre_technique="T1595",
                    source=ip,
                    evidence_count=len(sorted_evs),
                    summary=f"{peak} HTTP 4xx responses within {window_seconds}s from {ip}.",
                    samples=tuple(e.raw for e in sorted_evs[:3]),
                )
            )

    iocs = {
        "suspicious_ips": sorted(suspicious_ips),
        "probed_paths": sorted(suspicious_paths),
    }
    return findings, iocs


def detect_ebpf_threats(events: list[EbpfEvent]) -> tuple[list[Finding], dict[str, list[str]]]:
    """Analyze ArxOS eBPF syscall telemetry for credential reads and temp-dir execution."""
    findings: list[Finding] = []
    flagged_comms: set[str] = set()
    flagged_paths: set[str] = set()

    cred_reads: list[EbpfEvent] = []
    passwd_reads: list[EbpfEvent] = []
    tmp_execs: list[EbpfEvent] = []
    shell_spawns: list[EbpfEvent] = []

    for ev in events:
        if ev.event_type == "SENSITIVE_FILE_ACCESS" and ev.uid != 0:
            if ev.arg in _SENSITIVE_EBPF_PATHS:
                cred_reads.append(ev)
                flagged_comms.add(ev.comm)
                flagged_paths.add(ev.arg)
            else:
                passwd_reads.append(ev)
                flagged_comms.add(ev.comm)
                flagged_paths.add(ev.arg)
        elif ev.event_type == "EXEC":
            if ev.arg.startswith(_TMP_EXEC_PREFIXES):
                tmp_execs.append(ev)
                flagged_comms.add(ev.comm)
                flagged_paths.add(ev.arg)
            elif ev.comm in _INTERACTIVE_SHELLS and ev.uid != 0:
                shell_spawns.append(ev)
                flagged_comms.add(ev.comm)

    if cred_reads:
        findings.append(
            Finding(
                rule_id="EBPF-001",
                title="Unprivileged Access to Sensitive Credential / Kernel Memory Path",
                severity=Severity.CRITICAL,
                mitre_technique="T1003",
                source=", ".join(sorted({e.comm for e in cred_reads})),
                evidence_count=len(cred_reads),
                summary=f"{len(cred_reads)} non-root openat call(s) targeting {', '.join(sorted({e.arg for e in cred_reads}))}.",
                samples=tuple(e.raw for e in cred_reads[:3]),
            )
        )

    if tmp_execs:
        findings.append(
            Finding(
                rule_id="EBPF-002",
                title="Binary Execution from World-Writable Staging Directory",
                severity=Severity.HIGH,
                mitre_technique="T1059",
                source=", ".join(sorted({e.comm for e in tmp_execs})),
                evidence_count=len(tmp_execs),
                summary=f"{len(tmp_execs)} execve event(s) launched from /tmp, /dev/shm, or /var/tmp.",
                samples=tuple(e.raw for e in tmp_execs[:3]),
            )
        )

    if passwd_reads:
        findings.append(
            Finding(
                rule_id="EBPF-003",
                title="Non-Root Sensitive File Enumeration (/etc/passwd)",
                severity=Severity.LOW,
                mitre_technique="T1087",
                source=", ".join(sorted({e.comm for e in passwd_reads})),
                evidence_count=len(passwd_reads),
                summary=f"{len(passwd_reads)} non-root openat event(s) on /etc/passwd.",
                samples=tuple(e.raw for e in passwd_reads[:3]),
            )
        )

    if shell_spawns:
        findings.append(
            Finding(
                rule_id="EBPF-004",
                title="Unprivileged Shell / Network Utility Execve Observed",
                severity=Severity.LOW,
                mitre_technique="T1059",
                source=", ".join(sorted({e.comm for e in shell_spawns})),
                evidence_count=len(shell_spawns),
                summary=f"{len(shell_spawns)} unprivileged shell/netcat execve call(s).",
                samples=tuple(e.raw for e in shell_spawns[:3]),
            )
        )

    iocs = {
        "flagged_processes": sorted(flagged_comms),
        "flagged_paths": sorted(flagged_paths),
    }
    return findings, iocs
