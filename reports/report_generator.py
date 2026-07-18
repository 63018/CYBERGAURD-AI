"""
reports/report_generator.py
=============================
Generates CSV and JSON threat reports from the SQLite database, for
download from the dashboard or from the CLI. Reports are timestamped and
written into reports/generated/.
"""

import csv
import json
from datetime import datetime, timezone

import config
from backend.database import fetch_all
from backend.logger import get_logger

logger = get_logger("reports.report_generator")


def _timestamped_filename(prefix: str, extension: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"{prefix}_{stamp}.{extension}"


def generate_csv_report(table: str = "threats", limit: int = 5000) -> str:
    """Write the given table to a CSV file and return its absolute path."""
    rows = fetch_all(table, limit=limit)
    filename = _timestamped_filename(f"{table}_report", "csv")
    path = config.REPORTS_DIR / filename

    if not rows:
        path.write_text("No data available for this report.\n")
        logger.warning("Generated empty CSV report for table '%s'.", table)
        return str(path)

    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    logger.info("CSV report generated: %s (%d rows)", path, len(rows))
    return str(path)


def generate_json_report(table: str = "threats", limit: int = 5000) -> str:
    """Write the given table to a JSON file and return its absolute path."""
    rows = fetch_all(table, limit=limit)
    filename = _timestamped_filename(f"{table}_report", "json")
    path = config.REPORTS_DIR / filename

    report_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "table": table,
        "row_count": len(rows),
        "records": rows,
    }
    path.write_text(json.dumps(report_payload, indent=2, default=str))
    logger.info("JSON report generated: %s (%d rows)", path, len(rows))
    return str(path)


def generate_full_incident_report() -> dict:
    """
    Build a single consolidated summary report (used by the dashboard's
    "Analytics" page export button) combining logs, threats, and mitigations.
    """
    logs = fetch_all("logs", limit=5000)
    threats = fetch_all("threats", limit=5000)
    mitigations = fetch_all("mitigations", limit=5000)
    blocked_ips = fetch_all("blocked_ips", limit=5000)

    severity_breakdown: dict[str, int] = {}
    for threat in threats:
        severity_breakdown[threat["severity"]] = severity_breakdown.get(threat["severity"], 0) + 1

    attack_type_breakdown: dict[str, int] = {}
    for threat in threats:
        attack_type_breakdown[threat["attack_type"]] = attack_type_breakdown.get(threat["attack_type"], 0) + 1

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total_logs_processed": len(logs),
        "total_threats_detected": len(threats),
        "total_mitigations_applied": len(mitigations),
        "total_ips_blocked": len(blocked_ips),
        "severity_breakdown": severity_breakdown,
        "attack_type_breakdown": attack_type_breakdown,
    }

    filename = _timestamped_filename("incident_summary", "json")
    path = config.REPORTS_DIR / filename
    path.write_text(json.dumps(summary, indent=2, default=str))
    logger.info("Consolidated incident summary generated: %s", path)

    summary["report_path"] = str(path)
    return summary
