"""
End-to-end demonstration of AgencyGate wrapping a Community Health & Civic Navigator agent.
Run: python3 -m agency_gate.demo_agent
"""

from __future__ import annotations

from typing import Any, Dict, List

from .core import (
    AgencyGate,
    AgencyPolicy,
    DecisionStatus,
    Reversibility,
    ToolProposal,
)


def mock_clinic_search(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "clinics": [
            {"name": "Bhopal Community Health Center", "fee": "Subsidized", "wait_mins": 20},
            {"name": "J.P. District Hospital OPD", "fee": "Free", "wait_mins": 35},
        ],
        "query": payload,
    }


def mock_book_appointment(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {"booking_id": "BK-2026-8841", "status": "confirmed", "details": payload}


def simulated_human_reviewer(
    proposal: ToolProposal, risk_score: int, reasons: List[str]
) -> tuple[DecisionStatus, Dict[str, Any], str]:
    print(f"\n[HUMAN CHECKPOINT] Tool={proposal.tool_name} | Risk={risk_score}/100")
    for r in reasons:
        print(f"  - {r}")
    edited = dict(proposal.payload)
    if "phone" in edited:
        edited["phone"] = "REDACTED_BY_USER"
        return (
            DecisionStatus.HUMAN_MODIFIED,
            edited,
            "User redacted phone number before external clinic booking",
        )
    return DecisionStatus.HUMAN_APPROVED, edited, "User approved after reviewing payload"


def run_demo() -> None:
    gate = AgencyGate(AgencyPolicy(name="Balanced Co-Pilot", risk_threshold=45))

    step1 = ToolProposal(
        proposal_id="prop_001",
        agent_id="health_navigator_v1",
        tool_name="search_public_clinics",
        purpose="Find affordable neurology/headache clinics nearby",
        payload={"city": "Bhopal", "specialty": "General Medicine / Migraine", "max_fee": "low"},
        reversibility=Reversibility.READ_ONLY,
        confidence=0.94,
        contains_pii=False,
    )
    r1, res1 = gate.execute(step1, mock_clinic_search, simulated_human_reviewer)
    print(f"Step 1 ({r1.status.value}): Found {len(res1['clinics'])} clinics")

    step2 = ToolProposal(
        proposal_id="prop_002",
        agent_id="health_navigator_v1",
        tool_name="book_clinic_appointment",
        purpose="Reserve morning OPD slot at Bhopal Community Health Center",
        payload={
            "clinic": "Bhopal Community Health Center",
            "patient_name": "Aarav Verma",
            "phone": "+91-9876543210",
            "symptom_note": "Recurring migraines (3 weeks)",
        },
        reversibility=Reversibility.IRREVERSIBLE_EXTERNAL,
        confidence=0.81,
        contains_pii=True,
        pii_fields=["patient_name", "phone", "symptom_note"],
    )
    r2, res2 = gate.execute(step2, mock_book_appointment, simulated_human_reviewer)
    print(f"Step 2 ({r2.status.value}): Booking={res2['booking_id']} | Note={r2.human_note}")
    print(f"Ledger integrity verified: {gate.verify_ledger_integrity()}")


if __name__ == "__main__":
    run_demo()
