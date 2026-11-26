"""Tenant-scoped, redacted executive & audit reporting and CSV/JSON export generator (Module 11 / M10)."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from apps.api.audit import redact_dict


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def generate_executive_and_posture_report(
    *,
    tenant_id: str,
    tenant_name: str,
    environment_mode: str,
    identities: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    reviews: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a truthful, source-labelled executive report distinguishing synthetic fixtures from live lab data."""
    status_counts = {"PASS": 0, "FAIL": 0, "UNKNOWN": 0, "ERROR": 0}
    for f in findings:
        st = f.get("status", "UNKNOWN")
        status_counts[st] = status_counts.get(st, 0) + 1

    source_modes = sorted({i.get("source_mode", environment_mode) for i in identities} or {environment_mode})

    return {
        "report_type": "executive_identity_security_summary",
        "generated_at": utcnow().isoformat(),
        "tenant_id": tenant_id,
        "tenant_name": tenant_name,
        "data_provenance": {
            "primary_environment_mode": environment_mode,
            "observed_source_modes": source_modes,
            "contains_synthetic_fixtures": "synthetic_fixture" in source_modes,
            "contains_authorised_lab": "authorised_lab" in source_modes,
            "disclaimer": (
                "UNKNOWN findings reflect missing provider permissions or evaluation licence tiers "
                "and are never counted toward PASS compliance percentages."
            ),
        },
        "metrics": {
            "total_identities": len(identities),
            "privileged_identities": sum(1 for i in identities if i.get("is_privileged")),
            "tier0_and_ot_identities": sum(1 for i in identities if i.get("tier") in {"Tier0", "OT"}),
            "posture_counts": status_counts,
            "open_incidents": sum(1 for inc in incidents if inc.get("status") != "resolved"),
            "ics_ot_incidents": sum(1 for inc in incidents if inc.get("domain") == "ics_ot"),
            "active_review_campaigns": len(reviews),
        },
    }


def export_records_redacted(
    *,
    tenant_id: str,
    export_format: str,  # json | csv
    dataset_name: str,
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Export tenant-scoped records in redacted JSON or CSV format with provenance metadata."""
    fmt = export_format.lower().strip()
    if fmt not in {"json", "csv"}:
        raise ValueError("export_format must be 'json' or 'csv'.")

    sanitized_rows: list[dict[str, Any]] = []
    for row in records:
        if row.get("tenant_id") and row["tenant_id"] != tenant_id:
            raise PermissionError("Cross-tenant record blocked during export generation.")
        clean = redact_dict(dict(row))
        clean["tenant_id"] = tenant_id
        sanitized_rows.append(clean)

    if fmt == "json":
        content = json.dumps(
            {
                "tenant_id": tenant_id,
                "dataset": dataset_name,
                "exported_at": utcnow().isoformat(),
                "record_count": len(sanitized_rows),
                "records": sanitized_rows,
            },
            indent=2,
            default=str,
        )
    else:
        buf = io.StringIO()
        fieldnames = sorted({k for r in sanitized_rows for k in r.keys()}) if sanitized_rows else ["tenant_id"]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for r in sanitized_rows:
            writer.writerow({k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in r.items()})
        content = buf.getvalue()

    return {
        "tenant_id": tenant_id,
        "dataset": dataset_name,
        "format": fmt,
        "record_count": len(sanitized_rows),
        "content": content,
    }
