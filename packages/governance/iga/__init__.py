"""Identity Governance & Administration (IGA): SoD rules, Certification Reviews, and JML Simulation (Module 6 / M04)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class SeparationOfDutiesRule:
    rule_id: str
    name: str
    conflicting_entitlements_a: set[str]
    conflicting_entitlements_b: set[str]
    rationale: str


DEFAULT_SOD_RULES: list[SeparationOfDutiesRule] = [
    SeparationOfDutiesRule(
        rule_id="SOD-FIN-001",
        name="Accounts Payable Approver vs Vendor Master Creator",
        conflicting_entitlements_a={"SG-Finance-AP-Approvers", "S-1-5-21-384920192-3200"},
        conflicting_entitlements_b={"SG-Finance-Vendor-Creators", "S-1-5-21-384920192-3201"},
        rationale="An identity that can both create new vendor bank records and approve wire transfers can execute fraudulent disbursements.",
    ),
    SeparationOfDutiesRule(
        rule_id="SOD-IAM-002",
        name="Identity Policy Administrator vs Audit Log Reviewer",
        conflicting_entitlements_a={"Global Administrator", "Privileged Role Administrator"},
        conflicting_entitlements_b={"Compliance-Audit-SignOff-Owner"},
        rationale="Privileged directory administrators must not certify their own compliance audit campaigns.",
    ),
    SeparationOfDutiesRule(
        rule_id="SOD-OT-003",
        name="External OT Vendor Conduit vs Safety Instrumented System (SIS) Override Approver",
        conflicting_entitlements_a={"Purdue Level 2 HMI Historian & Breaker Control", "ics-zone-l2-hmi-control"},
        conflicting_entitlements_b={"SIS-Safety-Interlock-Approver"},
        rationale="External maintenance vendors must not hold autonomous approval rights over safety instrumented interlocks.",
    ),
]


def evaluate_sod_conflicts(
    current_entitlements: set[str],
    proposed_entitlement: str,
    rules: list[SeparationOfDutiesRule] | None = None,
) -> list[dict[str, str]]:
    """Check whether granting `proposed_entitlement` to an identity with `current_entitlements` violates SoD."""
    active_rules = rules if rules is not None else DEFAULT_SOD_RULES
    combined = set(current_entitlements) | {proposed_entitlement}
    violations: list[dict[str, str]] = []

    for rule in active_rules:
        has_a = bool(combined & rule.conflicting_entitlements_a)
        has_b = bool(combined & rule.conflicting_entitlements_b)
        if has_a and has_b:
            violations.append(
                {
                    "rule_id": rule.rule_id,
                    "name": rule.name,
                    "rationale": rule.rationale,
                }
            )
    return violations


def simulate_jml_lifecycle_workflow(
    *,
    workflow_type: str,  # joiner | mover | leaver
    identity_id: str,
    identity_display: str,
    current_department: str | None,
    new_department: str | None,
    current_entitlements: list[str],
) -> dict[str, Any]:
    """Run a non-destructive Joiner/Mover/Leaver simulation producing auditable evidence without altering live accounts."""
    wf = workflow_type.lower().strip()
    if wf not in {"joiner", "mover", "leaver"}:
        raise ValueError("workflow_type must be 'joiner', 'mover', or 'leaver'.")

    proposed_changes: list[dict[str, Any]] = []
    sod_violations: list[str] = []

    if wf == "joiner":
        birthright_role = f"SG-Birthright-{new_department or 'General'}"
        proposed_changes.append(
            {
                "operation": "PROPOSE_GRANT_BIRTHRIGHT",
                "entitlement": birthright_role,
                "reason": f"Joiner onboarding for department '{new_department}' (Simulation Only).",
            }
        )
    elif wf == "mover":
        # Flag privilege creep from previous department and check SoD on new department role
        for ent in current_entitlements:
            proposed_changes.append(
                {
                    "operation": "PROPOSE_REVOKE_PRIOR_DEPT_ENTITLEMENT",
                    "entitlement": ent,
                    "reason": f"Department transfer {current_department} -> {new_department}: prevent privilege creep.",
                }
            )
        new_role = "SG-Finance-Vendor-Creators" if new_department == "Procurement" else f"SG-{new_department}-Standard"
        conflicts = evaluate_sod_conflicts(set(current_entitlements), new_role)
        for c in conflicts:
            sod_violations.append(f"{c['rule_id']}: {c['name']} ({c['rationale']})")
        proposed_changes.append(
            {
                "operation": "PROPOSE_GRANT_NEW_DEPT_ENTITLEMENT",
                "entitlement": new_role,
                "blocked_by_sod": len(conflicts) > 0,
                "reason": f"Mover assignment for '{new_department}'.",
            }
        )
    elif wf == "leaver":
        # Simulated offboarding: revoke sessions, remove all standing entitlements, disable account
        proposed_changes.append(
            {
                "operation": "SIMULATE_DISABLE_ACCOUNT",
                "target": identity_id,
                "reason": "Leaver workflow: disable sign-in and revoke refresh tokens (Simulated - live account untouched).",
            }
        )
        for ent in current_entitlements:
            proposed_changes.append(
                {
                    "operation": "SIMULATE_REMOVE_ENTITLEMENT",
                    "entitlement": ent,
                    "reason": "Leaver offboarding entitlement strip.",
                }
            )

    return {
        "workflow_type": wf,
        "identity_id": identity_id,
        "identity_display": identity_display,
        "simulation_only": True,
        "live_account_modified": False,
        "previous_department": current_department,
        "new_department": new_department,
        "proposed_changes": proposed_changes,
        "sod_violations": sod_violations,
        "simulated_at": utcnow().isoformat(),
    }
