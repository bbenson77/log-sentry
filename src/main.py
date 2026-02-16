#!/usr/bin/env python3
"""
Log-Sentry v9
SOC-style auth.log triage:
- Failed login summary by IP
- Brute force threshold detection
- Brute force burst (N attempts within X seconds)
- Password spray detection (unique usernames per IP)
- Risk scoring engine
- Attack timeline engine (chronological events w/ severity + tags)
- JSON + HTML report outputs
- CLI overrides + config.yml support
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml  # pip install pyyaml
import html as html_lib


TOOL_NAME = "Log-Sentry"
VERSION = "v9"


# -----------------------------
# Models
# -----------------------------
@dataclass
class AuthEvent:
    ts: dt.datetime  # UTC
    ip: str
    status: str  # "FAILED" or "ACCEPTED"
    user: str
    invalid_user: bool


# -----------------------------
# Config
# -----------------------------
DEFAULT_CONFIG: Dict[str, Any] = {
    "log_path": "samples/auth.log",
    "thresholds": {
        "brute_force_count": 6,
        "brute_force_window_seconds": 60,
        "password_spray_unique_users": 5,
    },
    "output": {
        "json_report_path": "reports/report.json",
        "html_report_path": "reports/report.html",
    },
    "scoring": {
        "weights": {
            "brute_force_burst": 60,
            "password_spray": 40,
            "brute_force_threshold": 20,
            "high_failed_volume": 20,
        },
        "thresholds": {
            "high_failed_volume_count": 10,
            "severity_high": 80,
            "severity_medium": 40,
        },
    },
    # Optional: if you want stable years in timestamps
    # "year": 2026
}


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge override into base."""
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(config_path: Path) -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if config_path.exists():
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError("config.yml must be a YAML mapping (top-level dict).")
        cfg = deep_merge(cfg, raw)
    return cfg


# -----------------------------
# Parsing auth.log
# -----------------------------
FAILED_RE = re.compile(
    r"""
    ^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+
    (?P<host>\S+)\s+sshd\[\d+\]:\s+
    Failed\spassword\sfor\s
    (?:(?P<invalid>invalid\suser)\s+)?
    (?P<user>\S+)\s+
    from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    """,
    re.VERBOSE,
)

ACCEPTED_RE = re.compile(
    r"""
    ^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+
    (?P<host>\S+)\s+sshd\[\d+\]:\s+
    Accepted\spassword\sfor\s
    (?P<user>\S+)\s+
    from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    """,
    re.VERBOSE,
)

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def parse_timestamp(mon: str, day: str, time_str: str, year: int) -> dt.datetime:
    m = MONTHS.get(mon)
    if not m:
        raise ValueError(f"Unknown month: {mon}")
    d = int(day)
    hh, mm, ss = [int(x) for x in time_str.split(":")]
    # Treat log timestamps as UTC for this lab project
    return dt.datetime(year, m, d, hh, mm, ss, tzinfo=dt.timezone.utc)


def parse_auth_log(log_path: Path, year: int) -> List[AuthEvent]:
    if not log_path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    events: List[AuthEvent] = []
    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue

        m_fail = FAILED_RE.match(line)
        if m_fail:
            ts = parse_timestamp(m_fail["mon"], m_fail["day"], m_fail["time"], year)
            invalid_user = m_fail["invalid"] is not None
            user = m_fail["user"]
            ip = m_fail["ip"]
            events.append(AuthEvent(ts=ts, ip=ip, status="FAILED", user=user, invalid_user=invalid_user))
            continue

        m_acc = ACCEPTED_RE.match(line)
        if m_acc:
            ts = parse_timestamp(m_acc["mon"], m_acc["day"], m_acc["time"], year)
            user = m_acc["user"]
            ip = m_acc["ip"]
            events.append(AuthEvent(ts=ts, ip=ip, status="ACCEPTED", user=user, invalid_user=False))
            continue

    events.sort(key=lambda e: e.ts)
    return events


# -----------------------------
# Detection logic
# -----------------------------
def failed_attempts_by_ip(events: List[AuthEvent]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for e in events:
        if e.status == "FAILED":
            counts[e.ip] = counts.get(e.ip, 0) + 1
    return counts


def detect_brute_force_threshold(failed_by_ip: Dict[str, int], threshold: int) -> Dict[str, int]:
    return {ip: cnt for ip, cnt in failed_by_ip.items() if cnt >= threshold}


def detect_password_spray(events: List[AuthEvent], unique_user_threshold: int) -> Dict[str, List[str]]:
    # unique usernames attempted (FAILED) per IP
    per_ip_users: Dict[str, set] = {}
    for e in events:
        if e.status != "FAILED":
            continue
        per_ip_users.setdefault(e.ip, set()).add(e.user)

    flagged: Dict[str, List[str]] = {}
    for ip, users in per_ip_users.items():
        if len(users) >= unique_user_threshold:
            flagged[ip] = sorted(users)
    return flagged


def detect_brute_force_burst(
    events: List[AuthEvent],
    count_threshold: int,
    window_seconds: int,
) -> Dict[str, Dict[str, Any]]:
    """
    For each IP, find a window of 'window_seconds' where failed attempts >= count_threshold.
    Returns ip -> {attempts, window_seconds, start_utc, end_utc}
    """
    # collect failed timestamps by IP
    ip_times: Dict[str, List[dt.datetime]] = {}
    for e in events:
        if e.status == "FAILED":
            ip_times.setdefault(e.ip, []).append(e.ts)

    results: Dict[str, Dict[str, Any]] = {}
    w = dt.timedelta(seconds=window_seconds)

    for ip, times in ip_times.items():
        # sliding window
        i = 0
        best: Optional[Tuple[int, int]] = None  # (start_idx, end_idx_exclusive)
        for j in range(len(times)):
            while times[j] - times[i] > w:
                i += 1
            window_count = j - i + 1
            if window_count >= count_threshold:
                best = (i, j + 1)
                break  # first qualifying window (chronological)
        if best:
            s, eidx = best
            start = times[s]
            end = times[eidx - 1]
            results[ip] = {
                "attempts": eidx - s,
                "window_seconds": window_seconds,
                "start_utc": start.isoformat(),
                "end_utc": end.isoformat(),
            }

    return results


# -----------------------------
# Risk scoring
# -----------------------------
def score_risks(
    failed_by_ip: Dict[str, int],
    brute_force_burst: Dict[str, Dict[str, Any]],
    password_spray: Dict[str, List[str]],
    brute_force_threshold: Dict[str, int],
    scoring_cfg: Dict[str, Any],
) -> Dict[str, Dict[str, Any]]:
    weights = scoring_cfg.get("weights", {})
    th = scoring_cfg.get("thresholds", {})

    high_failed_volume_count = int(th.get("high_failed_volume_count", 10))
    severity_high = int(th.get("severity_high", 80))
    severity_medium = int(th.get("severity_medium", 40))

    ips = set(failed_by_ip.keys()) | set(brute_force_burst.keys()) | set(password_spray.keys()) | set(brute_force_threshold.keys())

    out: Dict[str, Dict[str, Any]] = {}
    for ip in sorted(ips):
        score = 0
        reasons: List[str] = []

        if ip in brute_force_burst:
            w = int(weights.get("brute_force_burst", 60))
            score += w
            attempts = brute_force_burst[ip].get("attempts")
            window = brute_force_burst[ip].get("window_seconds")
            reasons.append(f"Brute force burst: {attempts} attempts in {window}s (+{w})")

        if ip in password_spray:
            w = int(weights.get("password_spray", 40))
            score += w
            reasons.append(f"Password spray: targeted {len(password_spray[ip])} users (+{w})")

        if ip in brute_force_threshold:
            w = int(weights.get("brute_force_threshold", 20))
            score += w
            reasons.append(f"Brute force threshold met: {brute_force_threshold[ip]} fails (+{w})")

        # Optional: "high failed volume" across whole log for that IP
        if failed_by_ip.get(ip, 0) >= high_failed_volume_count:
            w = int(weights.get("high_failed_volume", 20))
            score += w
            reasons.append(f"High failed volume: {failed_by_ip.get(ip)} fails (+{w})")

        if score > 100:
            score = 100

        if score >= severity_high:
            sev = "HIGH"
        elif score >= severity_medium:
            sev = "MEDIUM"
        else:
            sev = "LOW"

        out[ip] = {"score": score, "severity": sev, "reasons": reasons}

    return out


# -----------------------------
# Timeline
# -----------------------------
def build_attack_timeline(
    events: List[AuthEvent],
    risk_scores: Dict[str, Dict[str, Any]],
    brute_force_burst: Dict[str, Dict[str, Any]],
    password_spray: Dict[str, List[str]],
    brute_force_threshold: Dict[str, int],
) -> List[Dict[str, Any]]:
    timeline: List[Dict[str, Any]] = []

    for e in events:
        tags: List[str] = []
        if e.ip in brute_force_burst:
            tags.append("brute_force_burst")
        if e.ip in password_spray:
            tags.append("password_spray")
        if e.ip in brute_force_threshold:
            tags.append("brute_force_threshold")

        sev = (risk_scores.get(e.ip) or {}).get("severity", "LOW")

        timeline.append(
            {
                "time_utc": e.ts.isoformat(),
                "ip": e.ip,
                "status": e.status,
                "user": e.user,
                "invalid_user": e.invalid_user,
                "severity": sev,
                "tags": tags,
            }
        )

    timeline.sort(key=lambda x: x["time_utc"])
    return timeline


def print_attack_timeline(timeline: List[Dict[str, Any]]) -> None:
    print("\nAttack Timeline (chronological):")
    for row in timeline:
        t = row["time_utc"]
        ip = row["ip"]
        status = row["status"]
        user = row["user"]
        inv = "invalid_user" if row.get("invalid_user") else ""
        sev = row.get("severity", "LOW")
        tags = row.get("tags", [])
        tags_str = f" tags={','.join(tags)}" if tags else ""
        inv_str = f" {inv}".rstrip()
        print(f"  {t} | {ip} | {status:<8} | user={user}{inv_str} | sev={sev}{tags_str}")


# -----------------------------
# Reports
# -----------------------------
def ensure_parent_dir(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def write_json_report(report: Dict[str, Any], out_path: Path) -> Path:
    ensure_parent_dir(out_path)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return out_path


def _safe_len(x: Any) -> int:
    try:
        return len(x)  # type: ignore[arg-type]
    except Exception:
        return 0


def write_html_report(report: Dict[str, Any], out_path: Path) -> Path:
    ensure_parent_dir(out_path)

    summary = report.get("summary", {})
    failed_by_ip = (summary.get("failed_attempts_by_ip") or {})
    detections = report.get("detections", {})
    risk_scores = report.get("risk_scores", {})
    timeline = report.get("attack_timeline", [])

    brute_burst = detections.get("brute_force_burst", {})
    spray = detections.get("password_spray", {})
    brute_thr = detections.get("brute_force", {})

    # Tables
    failed_rows = ""
    if failed_by_ip:
        for ip, cnt in failed_by_ip.items():
            failed_rows += f"<tr><td>{html_lib.escape(str(ip))}</td><td>{html_lib.escape(str(cnt))}</td></tr>\n"
    else:
        failed_rows = "<tr><td colspan='2'>None</td></tr>"

    # Brute burst rows
    burst_rows = ""
    if brute_burst:
        for ip, d in brute_burst.items():
            burst_rows += (
                "<tr>"
                f"<td>{html_lib.escape(str(ip))}</td>"
                f"<td>{html_lib.escape(str(d.get('attempts', '')))}</td>"
                f"<td>{html_lib.escape(str(d.get('window_seconds', '')))}</td>"
                f"<td>{html_lib.escape(str(d.get('start_utc', '')))}</td>"
                f"<td>{html_lib.escape(str(d.get('end_utc', '')))}</td>"
                "</tr>\n"
            )
    else:
        burst_rows = "<tr><td colspan='5'>None</td></tr>"

    # Spray rows
    spray_rows = ""
    if isinstance(spray, dict) and spray:
        for ip, users_list in spray.items():
            # users_list might be list or dict depending on older versions; normalize
            if isinstance(users_list, dict):
                # fallback: if someone accidentally stored dict
                users = list(users_list.keys())
            elif isinstance(users_list, list):
                users = users_list
            else:
                users = [str(users_list)]

            spray_rows += (
                "<tr>"
                f"<td>{html_lib.escape(str(ip))}</td>"
                f"<td>{html_lib.escape(str(len(users)))}</td>"
                f"<td>{html_lib.escape(', '.join([str(u) for u in users]))}</td>"
                "</tr>\n"
            )
    else:
        spray_rows = "<tr><td colspan='3'>None</td></tr>"

    # Brute threshold rows
    thr_rows = ""
    thr_threshold = brute_thr.get("threshold", "")
    flagged_thr = brute_thr.get("flagged", {})
    if flagged_thr:
        for ip, cnt in flagged_thr.items():
            thr_rows += (
                "<tr>"
                f"<td>{html_lib.escape(str(ip))}</td>"
                f"<td>{html_lib.escape(str(cnt))}</td>"
                "</tr>\n"
            )
    else:
        thr_rows = "<tr><td colspan='2'>None</td></tr>"

    # Risk rows
    risk_rows = ""
    if risk_scores:
        for ip, d in risk_scores.items():
            reasons = d.get("reasons", [])
            reasons_str = " | ".join([str(r) for r in reasons]) if reasons else ""
            risk_rows += (
                "<tr>"
                f"<td>{html_lib.escape(str(ip))}</td>"
                f"<td>{html_lib.escape(str(d.get('score', '')))}</td>"
                f"<td>{html_lib.escape(str(d.get('severity', '')))}</td>"
                f"<td>{html_lib.escape(reasons_str)}</td>"
                "</tr>\n"
            )
    else:
        risk_rows = "<tr><td colspan='4'>None</td></tr>"

    # Timeline rows
    timeline_rows = ""
    if isinstance(timeline, list) and timeline:
        for row in timeline:
            tags = row.get("tags", [])
            tags_str = ", ".join(tags) if isinstance(tags, list) else str(tags)
            timeline_rows += (
                "<tr>"
                f"<td>{html_lib.escape(str(row.get('time_utc','')))}</td>"
                f"<td>{html_lib.escape(str(row.get('ip','')))}</td>"
                f"<td>{html_lib.escape(str(row.get('status','')))}</td>"
                f"<td>{html_lib.escape(str(row.get('user','')))}</td>"
                f"<td>{html_lib.escape(str(row.get('severity','')))}</td>"
                f"<td>{html_lib.escape(tags_str)}</td>"
                "</tr>\n"
            )
    else:
        timeline_rows = "<tr><td colspan='6'>None</td></tr>"

    generated = report.get("generated_at_utc", "")
    log_path = (report.get("input") or {}).get("log_path", "")

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{TOOL_NAME} Investigation Report</title>
<style>
  body {{
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif;
    background: #0b1220;
    color: #e6edf6;
    margin: 0;
    padding: 24px;
  }}
  h1, h2 {{
    margin: 0 0 12px 0;
  }}
  .sub {{
    color: #9fb1c7;
    font-size: 13px;
    margin-bottom: 18px;
  }}
  .card {{
    background: #0f1b33;
    border: 1px solid #1b2a4d;
    border-radius: 14px;
    padding: 16px;
    margin: 14px 0;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 10px;
    font-size: 14px;
  }}
  th, td {{
    padding: 10px 12px;
    border-bottom: 1px solid #1b2a4d;
    vertical-align: top;
  }}
  th {{
    text-align: left;
    color: #b9c7dc;
    font-weight: 600;
  }}
  .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 12px;
    border: 1px solid #2a3c66;
    color: #b9c7dc;
  }}
</style>
</head>
<body>

<h1>{TOOL_NAME} Investigation Report <span class="pill">{VERSION}</span></h1>
<div class="sub">Generated (UTC): {html_lib.escape(str(generated))}<br>Log Path: {html_lib.escape(str(log_path))}</div>

<div class="card">
  <h2>Summary</h2>
  <table>
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Total failed attempts</td><td>{html_lib.escape(str((report.get("input") or {{}}).get("total_failed_attempts", "")))}</td></tr>
    <tr><td>Unique IPs</td><td>{html_lib.escape(str((report.get("input") or {{}}).get("unique_ips", "")))}</td></tr>
  </table>

  <h3 style="margin-top:14px;">Failed Attempts by IP</h3>
  <table>
    <tr><th>IP</th><th>Failed Attempts</th></tr>
    {failed_rows}
  </table>
</div>

<div class="card">
  <h2>Detections</h2>

  <h3>Brute Force Burst</h3>
  <table>
    <tr><th>IP</th><th>Attempts</th><th>Window (s)</th><th>Start (UTC)</th><th>End (UTC)</th></tr>
    {burst_rows}
  </table>

  <h3 style="margin-top:14px;">Password Spray</h3>
  <div class="sub">Unique user threshold: {html_lib.escape(str((detections.get("password_spray_meta") or {{}}).get("unique_user_threshold", "")))}</div>
  <table>
    <tr><th>IP</th><th>Unique Users</th><th>Usernames</th></tr>
    {spray_rows}
  </table>

  <h3 style="margin-top:14px;">Brute Force (Threshold)</h3>
  <div class="sub">Threshold: {html_lib.escape(str(thr_threshold))}</div>
  <table>
    <tr><th>IP</th><th>Failed Attempts</th></tr>
    {thr_rows}
  </table>
</div>

<div class="card">
  <h2>Risk Scores</h2>
  <table>
    <tr><th>IP</th><th>Score</th><th>Severity</th><th>Reasons</th></tr>
    {risk_rows}
  </table>
</div>

<div class="card">
  <h2>Attack Timeline (chronological)</h2>
  <table>
    <tr><th>Time (UTC)</th><th>IP</th><th>Status</th><th>User</th><th>Severity</th><th>Tags</th></tr>
    {timeline_rows}
  </table>
</div>

</body>
</html>
"""
    out_path.write_text(html_doc, encoding="utf-8")
    return out_path


# -----------------------------
# CLI
# -----------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="log-sentry",
        description="SOC-style auth.log triage: brute force, password spray, risk scoring, reports",
    )
    p.add_argument("--config", default="config.yml", help="Path to config.yml (default: config.yml)")
    p.add_argument("--log", default=None, help="Override log_path (e.g. samples/auth.log)")
    p.add_argument("--out-json", default=None, help="Override JSON output path (e.g. reports/report.json)")
    p.add_argument("--out-html", default=None, help="Override HTML output path (e.g. reports/report.html)")

    p.add_argument("--no-json", action="store_true", help="Disable JSON output")
    p.add_argument("--no-html", action="store_true", help="Disable HTML output")
    p.add_argument("--no-risk", action="store_true", help="Disable risk scoring")
    p.add_argument("--no-timeline", action="store_true", help="Disable timeline output")

    p.add_argument("--year", type=int, default=None, help="Force the year used for timestamps (e.g. 2026)")
    p.add_argument("--version", action="store_true", help="Print version and exit")
    return p


# -----------------------------
# Main
# -----------------------------
def main() -> None:
    args = build_arg_parser().parse_args()

    if args.version:
        print(f"{TOOL_NAME} {VERSION}")
        return

    root = Path(__file__).resolve().parents[1]  # project root (../)
    cfg_path = (root / args.config).resolve()
    cfg = load_config(cfg_path)

    # Determine year for timestamps
    year = args.year if args.year is not None else int(cfg.get("year", dt.datetime.now(dt.timezone.utc).year))

    # Paths (config + overrides)
    log_path = Path(args.log) if args.log else Path(cfg["log_path"])
    log_path = (root / log_path).resolve() if not log_path.is_absolute() else log_path

    json_out = Path(args.out_json) if args.out_json else Path(cfg["output"]["json_report_path"])
    html_out = Path(args.out_html) if args.out_html else Path(cfg["output"]["html_report_path"])
    json_out = (root / json_out).resolve() if not json_out.is_absolute() else json_out
    html_out = (root / html_out).resolve() if not html_out.is_absolute() else html_out

    thr = cfg.get("thresholds", {})
    brute_force_count = int(thr.get("brute_force_count", 6))
    brute_force_window_seconds = int(thr.get("brute_force_window_seconds", 60))
    password_spray_unique_users = int(thr.get("password_spray_unique_users", 5))

    print(f"=== {TOOL_NAME} {VERSION} ===\n")

    # Parse events
    events = parse_auth_log(log_path, year=year)

    # Summary
    failed_by_ip = failed_attempts_by_ip(events)
    total_failed = sum(failed_by_ip.values())
    unique_ips = len(failed_by_ip.keys())

    print("Failed Login Summary (by IP):")
    for ip, cnt in sorted(failed_by_ip.items(), key=lambda x: x[1], reverse=True):
        print(f"  {ip}: {cnt} failed attempts")
    print("\nDetections:\n")

    # Detections
    brute_threshold_flagged = detect_brute_force_threshold(failed_by_ip, brute_force_count)
    brute_burst = detect_brute_force_burst(events, brute_force_count, brute_force_window_seconds)
    spray_flagged = detect_password_spray(events, password_spray_unique_users)

    # Print detections (terminal)
    if brute_burst:
        print("[Brute Force Burst]")
        for ip, d in brute_burst.items():
            print(f"  [ALERT] {ip} hit {d.get('attempts')} attempts in {d.get('window_seconds')}s")
            print(f"          Window: {d.get('start_utc')} -> {d.get('end_utc')}")
        print()

    if spray_flagged:
        print("[Password Spray]")
        for ip, users in spray_flagged.items():
            print(f"  [ALERT] {ip} targeted {len(users)} usernames (>= {password_spray_unique_users})")
            print(f"          Users: {', '.join(users)}")
        print()

    if brute_threshold_flagged:
        print("[Brute Force Threshold]")
        for ip, cnt in brute_threshold_flagged.items():
            print(f"  [ALERT] {ip} has {cnt} failed attempts (>= {brute_force_count})")
        print()

    # Build detections object for report
    detections: Dict[str, Any] = {
        "brute_force": {"threshold": brute_force_count, "flagged": brute_threshold_flagged},
        "brute_force_burst": brute_burst,
        "password_spray": spray_flagged,
        "password_spray_meta": {"unique_user_threshold": password_spray_unique_users},
        "burst_meta": {"count_threshold": brute_force_count, "window_seconds": brute_force_window_seconds},
    }

    # Risk scoring
    risk_scores: Dict[str, Any] = {}
    if not args.no_risk:
        risk_scores = score_risks(
            failed_by_ip=failed_by_ip,
            brute_force_burst=brute_burst,
            password_spray=spray_flagged,
            brute_force_threshold=brute_threshold_flagged,
            scoring_cfg=cfg.get("scoring", {}),
        )

        print("Risk Scores (highest first):")
        ranked = sorted(risk_scores.items(), key=lambda x: x[1].get("score", 0), reverse=True)
        for ip, d in ranked:
            print(f"  {ip} => {d.get('score')} ({d.get('severity')})")
            for r in d.get("reasons", []):
                print(f"    - {r}")
        print()

    # Timeline
    attack_timeline: List[Dict[str, Any]] = []
    if not args.no_timeline:
        attack_timeline = build_attack_timeline(
            events=events,
            risk_scores=risk_scores,
            brute_force_burst=brute_burst,
            password_spray=spray_flagged,
            brute_force_threshold=brute_threshold_flagged,
        )
        print_attack_timeline(attack_timeline)
        print()

    # Build report (IMPORTANT: timeline is embedded here so HTML never shows None)
    generated = dt.datetime.now(dt.timezone.utc).isoformat()
    report: Dict[str, Any] = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "generated_at_utc": generated,
        "input": {
            "log_path": str(log_path),
            "total_failed_attempts": total_failed,
            "unique_ips": unique_ips,
        },
        "summary": {
            "failed_attempts_by_ip": failed_by_ip,
        },
        "detections": detections,
        "risk_scores": risk_scores,
        "attack_timeline": attack_timeline,
        "output": {
            "json_report_path": str(json_out),
            "html_report_path": str(html_out),
        },
    }

    # Write outputs
    if not args.no_json:
        out_json_path = write_json_report(report, json_out)
        print(f"\nJSON report saved to: {out_json_path}")

    if not args.no_html:
        out_html_path = write_html_report(report, html_out)
        print(f"HTML report saved to: {out_html_path}")


if __name__ == "__main__":
    main()
