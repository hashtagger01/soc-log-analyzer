from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable

from .models import AuthEvent, EbpfEvent, HttpEvent

_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
_ISO_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+\S+\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
_FAILED_PW_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>[\w.-]+) from (?P<ip>[0-9a-fA-F:.]+)"
)
_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>[\w.-]+) from (?P<ip>[0-9a-fA-F:.]+)"
)
_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive) for (?P<user>[\w.-]+) from (?P<ip>[0-9a-fA-F:.]+)"
)
_SUDO_FAIL_RE = re.compile(r"user=(?P<user>[\w.-]+)")

_HTTP_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[^"]+)?"\s+(?P<status>\d{3})\s+\S+(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)

_EBPF_RE = re.compile(
    r"^\[EVENT:\s*(?P<etype>[A-Z_]+)\]\s+PID:\s*(?P<pid>\d+),\s+UID:\s*(?P<uid>\d+),\s+COMM:\s*(?P<comm>[^,]+),\s+ARG:\s*(?P<arg>.*)$"
)


def _parse_syslog_ts(raw_ts: str, default_year: int) -> datetime:
    cleaned = re.sub(r"\s+", " ", raw_ts.strip())
    parsed = datetime.strptime(f"{default_year} {cleaned}", "%Y %b %d %H:%M:%S")
    return parsed.replace(tzinfo=timezone.utc)


def _parse_iso_ts(raw_ts: str) -> datetime:
    ts = raw_ts.strip()
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    parsed = datetime.fromisoformat(ts)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def detect_log_type(lines: Iterable[str]) -> str:
    """Infer log format ('auth', 'http', or 'ebpf') from the first matching lines."""
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if _EBPF_RE.match(line):
            return "ebpf"
        if _HTTP_RE.match(line):
            return "http"
        if _SYSLOG_RE.match(line) or _ISO_LOG_RE.match(line):
            return "auth"
    raise ValueError("Unable to detect log format; pass --type explicitly.")


def parse_auth_log(
    lines: Iterable[str],
    default_year: int | None = None,
) -> tuple[int, list[AuthEvent]]:
    """Parse Linux SSH and sudo authentication log lines."""
    year = default_year or datetime.now(timezone.utc).year
    total = 0
    events: list[AuthEvent] = []

    for idx, raw in enumerate(lines, start=1):
        total = idx
        line = raw.strip()
        if not line:
            continue

        iso_match = _ISO_LOG_RE.match(line)
        if iso_match:
            ts = _parse_iso_ts(iso_match.group("ts"))
            proc = iso_match.group("proc")
            msg = iso_match.group("msg")
        else:
            sys_match = _SYSLOG_RE.match(line)
            if not sys_match:
                continue
            ts = _parse_syslog_ts(sys_match.group("ts"), year)
            proc = sys_match.group("proc")
            msg = sys_match.group("msg")

        if m := _FAILED_PW_RE.search(msg):
            events.append(AuthEvent(idx, ts, proc, "failed_login", m.group("user"), m.group("ip"), line))
        elif m := _INVALID_USER_RE.search(msg):
            events.append(AuthEvent(idx, ts, proc, "invalid_user", m.group("user"), m.group("ip"), line))
        elif m := _ACCEPTED_RE.search(msg):
            events.append(AuthEvent(idx, ts, proc, "accepted_login", m.group("user"), m.group("ip"), line))
        elif "sudo" in proc and "authentication failure" in msg:
            um = _SUDO_FAIL_RE.search(msg)
            user = um.group("user") if um else "unknown"
            events.append(AuthEvent(idx, ts, proc, "sudo_failure", user, None, line))

    return total, events


def parse_http_log(lines: Iterable[str]) -> tuple[int, list[HttpEvent]]:
    """Parse Common/Combined HTTP access log lines."""
    total = 0
    events: list[HttpEvent] = []

    for idx, raw in enumerate(lines, start=1):
        total = idx
        line = raw.strip()
        if not line:
            continue
        m = _HTTP_RE.match(line)
        if not m:
            continue
        ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        events.append(
            HttpEvent(
                line_no=idx,
                timestamp=ts,
                source_ip=m.group("ip"),
                method=m.group("method"),
                path=m.group("path"),
                status=int(m.group("status")),
                user_agent=m.group("ua") or "",
                raw=line,
            )
        )

    return total, events


def parse_ebpf_log(lines: Iterable[str]) -> tuple[int, list[EbpfEvent]]:
    """Parse ArxOS ebpf-monitor log events."""
    total = 0
    events: list[EbpfEvent] = []

    for idx, raw in enumerate(lines, start=1):
        total = idx
        line = raw.strip()
        if not line:
            continue
        m = _EBPF_RE.match(line)
        if not m:
            continue
        events.append(
            EbpfEvent(
                line_no=idx,
                event_type=m.group("etype"),
                pid=int(m.group("pid")),
                uid=int(m.group("uid")),
                comm=m.group("comm").strip(),
                arg=m.group("arg").strip(),
                raw=line,
            )
        )

    return total, events
