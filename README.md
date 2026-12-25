# SOC Log & Threat Analyzer

Lightweight Python triage CLI for analyzing Linux authentication logs, HTTP access logs, and eBPF syscall telemetry (`ebpf_monitor.c` output from [ArxOS](https://github.com/hashtagger01/arxos)) for security indicators.

Built with Python standard library modules (`argparse`, `collections.deque`, `re`, `urllib.parse`, `json`, `dataclasses`) so it runs with zero external dependencies.

## Supported Log Sources & Rules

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

## Usage

Run directly against any sample or production log file:

```bash
# Auto-detect log format and print triage summary
PYTHONPATH=src python -m soc_log_analyzer analyze samples/auth_sample.log

# Tune sliding window and export structured JSON
PYTHONPATH=src python -m soc_log_analyzer analyze samples/auth_sample.log \
  --type auth --threshold 5 --window 120 --format json --out auth_report.json

# Triage HTTP access logs to Markdown
PYTHONPATH=src python -m soc_log_analyzer analyze samples/http_access_sample.log \
  --format md --out web_triage.md

# Analyze ArxOS eBPF syscall monitor logs
PYTHONPATH=src python -m soc_log_analyzer analyze samples/ebpf_monitor_sample.log
```

Optional editable install (`soc-log-analyzer` CLI entrypoint):

```bash
pip install -e .
soc-log-analyzer analyze samples/auth_sample.log
```

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Author

Abhinav Kumar — B.Tech CSE (Cybersecurity), Quantum University  
[GitHub](https://github.com/hashtagger01) · [Portfolio](https://abhinav-cyber-portfolio.vercel.app/)
