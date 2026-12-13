"""
Shared domain tools across Human+Tech Week tracks (Healthspan, Flourishing Cities, Future of Work).
Used by both the MCP server and the Live HTTP Co-Pilot Console.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict

from .core import Reversibility


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    reversibility: Reversibility
    track: str
    input_schema: Dict[str, Any]
    handler: Callable[[Dict[str, Any]], Dict[str, Any]]


def search_public_clinics(payload: Dict[str, Any]) -> Dict[str, Any]:
    city = payload.get("city", "Bhopal")
    specialty = payload.get("specialty", "General Medicine")
    return {
        "city": city,
        "specialty": specialty,
        "clinics": [
            {"name": f"{city} Community Health Center", "fee": "Subsidized", "wait_mins": 20},
            {"name": f"{city} District Hospital OPD", "fee": "Free", "wait_mins": 35},
        ],
    }


def book_clinic_appointment(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "booking_id": "BK-2026-8841",
        "status": "confirmed",
        "clinic": payload.get("clinic", "Community Health Center"),
        "submitted_payload": payload,
    }


def lookup_transit_schedule(payload: Dict[str, Any]) -> Dict[str, Any]:
    route = payload.get("route", "BRTS-1")
    return {
        "route": route,
        "next_arrivals_mins": [4, 14, 26],
        "wheelchair_accessible": True,
    }


def submit_municipal_aid(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "application_id": "AID-2026-4092",
        "status": "submitted_for_review",
        "program": payload.get("program", "Utility & Housing Assistance"),
        "submitted_payload": payload,
    }


def match_upskilling_programs(payload: Dict[str, Any]) -> Dict[str, Any]:
    skill = payload.get("target_skill", "Data Literacy")
    return {
        "target_skill": skill,
        "programs": [
            {"title": f"Applied {skill} Micro-Credential", "cost": "Free (Public Grant)", "weeks": 6},
            {"title": f"Community {skill} Lab", "cost": "Stipend Eligible", "weeks": 8},
        ],
    }


def share_candidate_profile(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "dispatch_id": "CAND-2026-117",
        "status": "shared_with_employer",
        "employer": payload.get("employer", "CivicTech Guild"),
        "submitted_payload": payload,
    }


TOOL_REGISTRY: Dict[str, ToolSpec] = {
    "search_public_clinics": ToolSpec(
        name="search_public_clinics",
        description="Search affordable public clinics by city and specialty (read-only, no PII).",
        reversibility=Reversibility.READ_ONLY,
        track="02 Healthspan & Well-Being",
        input_schema={
            "type": "object",
            "properties": {
                "city": {"type": "string"},
                "specialty": {"type": "string"},
                "max_fee": {"type": "string"},
            },
            "required": ["city"],
        },
        handler=search_public_clinics,
    ),
    "book_clinic_appointment": ToolSpec(
        name="book_clinic_appointment",
        description="Book an external clinic appointment (irreversible external action, may contain PII).",
        reversibility=Reversibility.IRREVERSIBLE_EXTERNAL,
        track="02 Healthspan & Well-Being",
        input_schema={
            "type": "object",
            "properties": {
                "clinic": {"type": "string"},
                "patient_name": {"type": "string"},
                "phone": {"type": "string"},
                "symptom_note": {"type": "string"},
            },
            "required": ["clinic"],
        },
        handler=book_clinic_appointment,
    ),
    "lookup_transit_schedule": ToolSpec(
        name="lookup_transit_schedule",
        description="Look up public transit arrivals and accessibility (read-only).",
        reversibility=Reversibility.READ_ONLY,
        track="03 Flourishing Cities",
        input_schema={
            "type": "object",
            "properties": {"route": {"type": "string"}},
            "required": ["route"],
        },
        handler=lookup_transit_schedule,
    ),
    "submit_municipal_aid": ToolSpec(
        name="submit_municipal_aid",
        description="Submit a municipal assistance application (irreversible external action, sensitive PII).",
        reversibility=Reversibility.IRREVERSIBLE_EXTERNAL,
        track="03 Flourishing Cities",
        input_schema={
            "type": "object",
            "properties": {
                "program": {"type": "string"},
                "applicant_name": {"type": "string"},
                "aadhaar": {"type": "string"},
                "income": {"type": "string"},
            },
            "required": ["program"],
        },
        handler=submit_municipal_aid,
    ),
    "match_upskilling_programs": ToolSpec(
        name="match_upskilling_programs",
        description="Find public-grant upskilling and career transition programs (read-only).",
        reversibility=Reversibility.READ_ONLY,
        track="01 Future of Work & Agency",
        input_schema={
            "type": "object",
            "properties": {"target_skill": {"type": "string"}},
            "required": ["target_skill"],
        },
        handler=match_upskilling_programs,
    ),
    "share_candidate_profile": ToolSpec(
        name="share_candidate_profile",
        description="Share a candidate's profile with an external employer (irreversible external action, PII).",
        reversibility=Reversibility.IRREVERSIBLE_EXTERNAL,
        track="01 Future of Work & Agency",
        input_schema={
            "type": "object",
            "properties": {
                "employer": {"type": "string"},
                "full_name": {"type": "string"},
                "email": {"type": "string"},
                "phone": {"type": "string"},
            },
            "required": ["employer"],
        },
        handler=share_candidate_profile,
    ),
}
