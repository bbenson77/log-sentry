# src/cli.py
from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import yaml


@dataclass
class Settings:
    log_path: Path
    config_path: Path

    # Thresholds
    brute_force_count: int
    brute_force_window_seconds: int
    password_spray_unique_users: int

    # Output paths
    json_report_path: Optional[Path]
    html_report_path: Optional[Path]

    # Run flags
    quiet: bool
    debug: bool


def _load_yaml_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    data = yaml.safe_load(raw)
    return data or {}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="log-sentry",
        description="SOC-style SSH auth.log triage tool (brute force, spray, burst, risk scoring, reports).",
    )

    p.add_argument(
        "-c", "--config",
        default="config.yml",
        help="Path to config.yml (default: config.yml)",
    )

    p.add_argument(
        "-l", "--log",
        help="Path to auth.log to analyze (overrides config.yml log_path)",
    )

    p.add_argument(
        "--bf-count",
        type=int,
        help="Brute force threshold count (overrides config.yml thresholds.brute_force_count)",
    )

    p.add_argument(
        "--bf-window",
        type=int,
        help="Brute force burst window seconds (overrides config.yml thresholds.brute_force_window_seconds)",
    )

    p.add_argument(
        "--spray-users",
        type=int,
        help="Password spray unique users threshold (overrides config.yml thresholds.password_spray_unique_users)",
    )

    p.add_argument(
        "--out-dir",
        help="Output directory (overrides config.yml output paths). Writes report.json/report.html inside it.",
    )

    p.add_argument(
        "--json",
        action="store_true",
        help="Write JSON report (enabled by default unless you choose --no-json)",
    )
    p.add_argument(
        "--no-json",
        action="store_true",
        help="Disable JSON report output",
    )

    p.add_argument(
        "--html",
        action="store_true",
        help="Write HTML report (enabled by default unless you choose --no-html)",
    )
    p.add_argument(
        "--no-html",
        action="store_true",
        help="Disable HTML report output",
    )

    p.add_argument(
        "--quiet",
        action="store_true",
        help="Less console output (still prints key alerts + saved paths).",
    )
    p.add_argument(
        "--debug",
        action="store_true",
        help="Extra debug output.",
    )

    return p


def load_settings(argv: Optional[list[str]] = None) -> Settings:
    parser = build_parser()
    args = parser.parse_args(argv)

    config_path = Path(args.config).resolve()
    cfg = _load_yaml_config(config_path)

    # Defaults (match what you’ve been using)
    defaults = {
        "log_path": "samples/auth.log",
        "thresholds": {
            "brute_force_count": 6,
            "brute_force_window_seconds": 60,
            "password_spray_unique_users": 5,
        },
        "output": {
            "json_report_path": "reports/report.json",
            "html_report_path": "reports/report.html",
        }
    }

    # Merge config on top of defaults
    merged = defaults
    merged.update(cfg or {})

    # Pull from merged (then override with CLI)
    log_path = Path(args.log or merged.get("log_path", defaults["log_path"])).resolve()

    thresholds = merged.get("thresholds", {}) or {}
    bf_count = args.bf_count if args.bf_count is not None else thresholds.get("brute_force_count", 6)
    bf_window = args.bf_window if args.bf_window is not None else thresholds.get("brute_force_window_seconds", 60)
    spray_users = args.spray_users if args.spray_users is not None else thresholds.get("password_spray_unique_users", 5)

    # Output enable/disable logic
    # Default behavior: BOTH outputs on (like your project has been doing)
    write_json = True
    write_html = True

    if args.json:
        write_json = True
    if args.html:
        write_html = True
    if args.no_json:
        write_json = False
    if args.no_html:
        write_html = False

    out = merged.get("output", {}) or {}
    json_path = out.get("json_report_path", "reports/report.json")
    html_path = out.get("html_report_path", "reports/report.html")

    # If user supplies --out-dir, force paths into that folder
    if args.out_dir:
        out_dir = Path(args.out_dir).resolve()
        json_path = str(out_dir / "report.json")
        html_path = str(out_dir / "report.html")

    json_report_path = Path(json_path).resolve() if write_json else None
    html_report_path = Path(html_path).resolve() if write_html else None

    return Settings(
        log_path=log_path,
        config_path=config_path,
        brute_force_count=int(bf_count),
        brute_force_window_seconds=int(bf_window),
        password_spray_unique_users=int(spray_users),
        json_report_path=json_report_path,
        html_report_path=html_report_path,
        quiet=bool(args.quiet),
        debug=bool(args.debug),
    )
