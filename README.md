# SOC Log & Threat Analyzer

Lightweight Python triage CLI for analyzing Linux authentication logs, HTTP access logs, and eBPF syscall telemetry (`ebpf_monitor.c` output from [ArxOS](https://github.com/hashtagger01/arxos)) for security indicators.

Built with Python standard library modules (`argparse`, `collections.deque`, `re`, `urllib.parse`, `json`, `dataclasses`) so it runs with zero external dependencies across incident-response hosts.

## Architecture & Detection Flow

```mermaid
flowchart LR
    Logs["Raw Telemetry<br/>(auth.log / access.log / ebpf-monitor.log)"] --> Detect["Auto-Detect Log Format<br/>& Normalize Events"]
    Detect --> Auth["Auth Rules<br/>AUTH-001..003"]
    Detect --> Http["HTTP Rules<br/>WEB-001..006"]
    Detect --> Ebpf["eBPF Rules<br/>EBPF-001..004"]
    Auth & Http & Ebpf --> Report["MITRE ATT&CK Report<br/>(Terminal / JSON / Markdown)"]
    Report --> TB["TriageBoard Remediation Ingestion"]
```

## Supported Log Sources & Rules (13 Detectors)

### 1. Linux Authentication Logs (`auth.log` / syslog / ISO-8601)
- **AUTH-001 (`T1110`, HIGH):** Sliding-window SSH brute-force / password-spray detection per source IP.
- **AUTH-002 (`T1078`, CRITICAL):** Successful login from an IP immediately following a failed authentication burst.
- **AUTH-003 (`T1548`, MEDIUM):** Repeated `sudo` privilege-escalation authentication failures.

### 2. HTTP / Nginx Access Logs
- **WEB-001 (`T1190`, HIGH):** SQL injection probe patterns in URL-decoded paths.
- **WEB-002 (`T1190`, HIGH):** XSS payload probes (`<script`, `onerror=`, `javascript:`).
- **WEB-003 (`T1190`, HIGH):** Directory traversal and local file read indicators (`../`, `/etc/passwd`, `/etc/shadow`).
- **WEB-004 (`T1595`, MEDIUM):** Sensitive path enumeration (`/.env`, `/.git/config`, `/wp-login.php`, `/actuator/env`).
- **WEB-005 (`T1595`, MEDIUM):** Known offensive scanner user-agents (`sqlmap`, `nikto`, `nuclei`, `gobuster`).
- **WEB-006 (`T1595`, MEDIUM):** High-rate HTTP 4xx error bursts within a configurable sliding window.

### 3. ArxOS eBPF Syscall Telemetry (`ebpf-monitor.log`)
- **EBPF-001 (`T1003`, CRITICAL):** Non-root `openat` access attempts targeting `/etc/shadow` or `/proc/kcore`.
- **EBPF-002 (`T1059`, HIGH):** `execve` calls launched from writable staging directories (`/tmp/`, `/dev/shm/`, `/var/tmp/`).
- **EBPF-003 (`T1087`, LOW):** Non-root `/etc/passwd` reads.
- **EBPF-004 (`T1059`, LOW):** Unprivileged shell or network utility execution (`sh`, `bash`, `nc`, `socat`).

## Sample CLI Output

Running `PYTHONPATH=src python -m soc_log_analyzer analyze samples/auth_sample.log`:

```text
SOC Log Triage Report: samples/auth_sample.log
Log Type: auth | Lines: 11 | Parsed Events: 10
Findings Summary: CRITICAL=1 HIGH=1 MEDIUM=1 LOW=0
------------------------------------------------------------------------
[CRITICAL] AUTH-002 (T1078) | Successful Login Following Brute-Force Burst | Source: 185.220.101.45
  Source IP 185.220.101.45 authenticated as 'deploy' after repeated failed attempts.
[HIGH] AUTH-001 (T1110) | SSH Brute-Force / Password Spray Detected | Source: 185.220.101.45
  5 failed authentication attempts within 120s (total 5) targeting user(s): admin, deploy, postgres, root.
[MEDIUM] AUTH-003 (T1548) | Repeated Sudo Authentication Failures | Source: intern
  3 failed sudo privilege escalation attempts for user 'intern'.
------------------------------------------------------------------------
Extracted IOCs:
  suspicious_ips: 185.220.101.45
  targeted_users: admin, deploy, intern, postgres, root
```

## Security & Engineering Design

- **ReDoS & Parser Safety:** Deterministic substring matching and bounded line parsing avoid catastrophic regex backtracking on untrusted HTTP/auth logs.
- **Bounded Sliding Windows:** Uses `collections.deque` eviction windows so large log files triage cleanly without unbounded memory accumulation.
- **Double-Decoded HTTP Inspection:** Applies iterative URL unquoting prior to SQLi, XSS, and directory traversal checks.

## Usage

```bash
# Auto-detect log format and print triage summary
PYTHONPATH=src python -m soc_log_analyzer analyze samples/auth_sample.log

# Tune sliding window and export structured JSON (for TriageBoard ingestion)
PYTHONPATH=src python -m soc_log_analyzer analyze samples/auth_sample.log \
  --type auth --threshold 5 --window 120 --format json --out auth_report.json

# Triage HTTP access logs to Markdown
PYTHONPATH=src python -m soc_log_analyzer analyze samples/http_access_sample.log \
  --format md --out web_triage.md

# Analyze ArxOS eBPF syscall monitor logs
PYTHONPATH=src python -m soc_log_analyzer analyze samples/ebpf_monitor_sample.log
```

## Verification

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

- Verified `7/7` unit tests passing across auth, HTTP access, eBPF syscall telemetry, JSON serialization, and Markdown reporting.

## Author

Abhinav Kumar — B.Tech CSE (Cybersecurity), Quantum University  
[GitHub](https://github.com/hashtagger01) · [Portfolio](https://abhinav-cyber-portfolio.vercel.app/)
