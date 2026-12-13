"""
AgencyGate: Human-in-the-Loop Consent & Agency Middleware for AI Agents.
Designed for Human+Tech Week (Tracks 01-04).
"""

from __future__ import annotations

import copy
import functools
import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .pii import redact_fields, scan_payload_for_pii


class Reversibility(str, Enum):
    READ_ONLY = "read_only"
    REVERSIBLE_WRITE = "reversible_write"
    IRREVERSIBLE_EXTERNAL = "irreversible_external"


class DecisionStatus(str, Enum):
    AUTO_APPROVED = "auto_approved"
    HUMAN_APPROVED = "human_approved"
    HUMAN_MODIFIED = "human_modified"
    HUMAN_VETOED = "human_vetoed"
    PENDING_HUMAN = "pending_human"


@dataclass
class AgencyPolicy:
    name: str = "Balanced Co-Pilot"
    risk_threshold: int = 45  # 0-100; scores >= threshold require human checkpoint
    require_consent_for_pii: bool = True
    require_consent_for_irreversible: bool = True
    min_confidence_for_auto: float = 0.85
    auto_scan_pii: bool = True

    @classmethod
    def from_preset(cls, preset: str) -> "AgencyPolicy":
        key = preset.strip().lower()
        if key == "strict":
            return cls(
                name="Strict Oversight",
                risk_threshold=20,
                require_consent_for_pii=True,
                require_consent_for_irreversible=True,
                min_confidence_for_auto=0.95,
            )
        if key == "autonomous":
            return cls(
                name="High-Autonomy",
                risk_threshold=70,
                require_consent_for_pii=True,
                require_consent_for_irreversible=False,
                min_confidence_for_auto=0.70,
            )
        return cls(
            name="Balanced Co-Pilot",
            risk_threshold=45,
            require_consent_for_pii=True,
            require_consent_for_irreversible=True,
            min_confidence_for_auto=0.85,
        )


@dataclass
class ToolProposal:
    proposal_id: str
    agent_id: str
    tool_name: str
    purpose: str
    payload: Dict[str, Any]
    reversibility: Reversibility
    confidence: float  # 0.0 to 1.0
    contains_pii: bool = False
    pii_fields: List[str] = field(default_factory=list)
    detected_pii_fields: List[str] = field(default_factory=list)


@dataclass
class PendingCheckpoint:
    proposal: ToolProposal
    risk_score: int
    risk_reasons: List[str]
    created_at_utc: str
    tool_fn: Optional[Callable[[Dict[str, Any]], Any]] = field(default=None, repr=False)

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "proposal_id": self.proposal.proposal_id,
            "agent_id": self.proposal.agent_id,
            "tool_name": self.proposal.tool_name,
            "purpose": self.proposal.purpose,
            "payload": self.proposal.payload,
            "reversibility": self.proposal.reversibility.value,
            "confidence": self.proposal.confidence,
            "contains_pii": self.proposal.contains_pii,
            "pii_fields": self.proposal.pii_fields,
            "detected_pii_fields": self.proposal.detected_pii_fields,
            "risk_score": self.risk_score,
            "risk_reasons": self.risk_reasons,
            "created_at_utc": self.created_at_utc,
        }


@dataclass
class ConsentReceipt:
    receipt_id: str
    proposal_id: str
    tool_name: str
    risk_score: int
    risk_reasons: List[str]
    status: DecisionStatus
    final_payload: Dict[str, Any]
    human_note: str
    timestamp_utc: str
    prev_hash: str
    redacted_fields: List[str] = field(default_factory=list)
    entry_hash: str = ""

    def compute_hash(self) -> str:
        body = {
            "receipt_id": self.receipt_id,
            "proposal_id": self.proposal_id,
            "tool_name": self.tool_name,
            "risk_score": self.risk_score,
            "status": self.status.value,
            "final_payload": self.final_payload,
            "human_note": self.human_note,
            "timestamp_utc": self.timestamp_utc,
            "prev_hash": self.prev_hash,
        }
        serialized = json.dumps(body, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class AgencyGate:
    """Policy & Consent Gate that wraps AI agent tool calls with human oversight."""

    def __init__(
        self,
        policy: Optional[AgencyPolicy] = None,
        ledger_path: Optional[Union[str, Path]] = None,
    ) -> None:
        self.policy = policy or AgencyPolicy()
        self.ledger: List[ConsentReceipt] = []
        self.pending: Dict[str, PendingCheckpoint] = {}
        self.ledger_path = Path(ledger_path) if ledger_path else None
        if self.ledger_path and self.ledger_path.exists():
            self._load_ledger_from_disk()

    def _load_ledger_from_disk(self) -> None:
        assert self.ledger_path is not None
        loaded: List[ConsentReceipt] = []
        for line in self.ledger_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            raw = json.loads(line)
            loaded.append(
                ConsentReceipt(
                    receipt_id=raw["receipt_id"],
                    proposal_id=raw["proposal_id"],
                    tool_name=raw["tool_name"],
                    risk_score=int(raw["risk_score"]),
                    risk_reasons=list(raw["risk_reasons"]),
                    status=DecisionStatus(raw["status"]),
                    final_payload=dict(raw["final_payload"]),
                    human_note=raw["human_note"],
                    timestamp_utc=raw["timestamp_utc"],
                    prev_hash=raw["prev_hash"],
                    redacted_fields=list(raw.get("redacted_fields") or []),
                    entry_hash=raw["entry_hash"],
                )
            )
        self.ledger = loaded

    def _persist_receipt(self, receipt: ConsentReceipt) -> None:
        if not self.ledger_path:
            return
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with self.ledger_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(receipt), default=str, ensure_ascii=False) + "\n")

    def inspect_pii(self, proposal: ToolProposal) -> List[str]:
        """Merge agent-declared PII fields with deterministic scanner findings."""
        scanned = scan_payload_for_pii(proposal.payload) if self.policy.auto_scan_pii else []
        merged = sorted(set(proposal.pii_fields) | set(scanned))
        proposal.detected_pii_fields = scanned
        if merged:
            proposal.contains_pii = True
            proposal.pii_fields = merged
        return merged

    def evaluate_risk(self, proposal: ToolProposal) -> Tuple[int, List[str]]:
        score = 0
        reasons: List[str] = []

        pii_fields = self.inspect_pii(proposal)

        if proposal.reversibility == Reversibility.IRREVERSIBLE_EXTERNAL:
            score += 45
            reasons.append("Irreversible external action (+45)")
        elif proposal.reversibility == Reversibility.REVERSIBLE_WRITE:
            score += 20
            reasons.append("Reversible state write (+20)")
        else:
            score += 5
            reasons.append("Read-only lookup (+5)")

        if proposal.contains_pii:
            score += 30
            fields_str = ", ".join(pii_fields) if pii_fields else "sensitive data"
            auto_tag = " [auto-detected]" if proposal.detected_pii_fields else ""
            reasons.append(f"Contains PII/sensitive fields [{fields_str}]{auto_tag} (+30)")

        if proposal.confidence < self.policy.min_confidence_for_auto:
            uncertainty_penalty = round((1.0 - proposal.confidence) * 40)
            score += uncertainty_penalty
            reasons.append(
                f"Low agent confidence {proposal.confidence:.2f} (+{uncertainty_penalty})"
            )

        return min(100, score), reasons

    def requires_human_checkpoint(self, proposal: ToolProposal, risk_score: int) -> bool:
        if self.policy.require_consent_for_pii and proposal.contains_pii:
            return True
        if (
            self.policy.require_consent_for_irreversible
            and proposal.reversibility == Reversibility.IRREVERSIBLE_EXTERNAL
        ):
            return True
        if proposal.confidence < self.policy.min_confidence_for_auto:
            return True
        return risk_score >= self.policy.risk_threshold

    def _record_receipt(
        self,
        proposal: ToolProposal,
        risk_score: int,
        reasons: List[str],
        status: DecisionStatus,
        final_payload: Dict[str, Any],
        note: str,
    ) -> ConsentReceipt:
        prev_hash = self.ledger[-1].entry_hash if self.ledger else "GENESIS"
        protected: List[str] = []
        if status == DecisionStatus.HUMAN_VETOED:
            protected = list(proposal.pii_fields)
        elif status == DecisionStatus.HUMAN_MODIFIED:
            for k in proposal.pii_fields:
                orig_v = proposal.payload.get(k)
                new_v = final_payload.get(k)
                if new_v != orig_v:
                    protected.append(k)

        receipt = ConsentReceipt(
            receipt_id=f"rcpt_{len(self.ledger) + 1:04d}",
            proposal_id=proposal.proposal_id,
            tool_name=proposal.tool_name,
            risk_score=risk_score,
            risk_reasons=list(reasons),
            status=status,
            final_payload=copy.deepcopy(final_payload),
            human_note=note,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            prev_hash=prev_hash,
            redacted_fields=protected,
        )
        receipt.entry_hash = receipt.compute_hash()
        self.ledger.append(receipt)
        self._persist_receipt(receipt)
        return receipt

    def propose(
        self,
        proposal: ToolProposal,
        tool_fn: Callable[[Dict[str, Any]], Any],
    ) -> Tuple[Optional[ConsentReceipt], Optional[Any], Optional[PendingCheckpoint]]:
        """
        Evaluate a proposal. If auto-approved, executes immediately and returns
        (receipt, result, None). If human checkpoint is required, queues it in
        `self.pending` and returns (None, None, checkpoint).
        """
        risk_score, reasons = self.evaluate_risk(proposal)
        if not self.requires_human_checkpoint(proposal, risk_score):
            final_payload = copy.deepcopy(proposal.payload)
            receipt = self._record_receipt(
                proposal,
                risk_score,
                reasons,
                DecisionStatus.AUTO_APPROVED,
                final_payload,
                "Auto-approved under active AgencyPolicy",
            )
            return receipt, tool_fn(final_payload), None

        checkpoint = PendingCheckpoint(
            proposal=proposal,
            risk_score=risk_score,
            risk_reasons=reasons,
            created_at_utc=datetime.now(timezone.utc).isoformat(),
            tool_fn=tool_fn,
        )
        self.pending[proposal.proposal_id] = checkpoint
        return None, None, checkpoint

    def resolve_pending(
        self,
        proposal_id: str,
        status: DecisionStatus,
        final_payload: Optional[Dict[str, Any]] = None,
        human_note: str = "",
        redact_pii: bool = False,
    ) -> Tuple[ConsentReceipt, Optional[Any]]:
        """Resolve a queued PendingCheckpoint with human approval, modification, or veto."""
        if proposal_id not in self.pending:
            raise KeyError(f"No pending checkpoint found for proposal_id='{proposal_id}'")
        checkpoint = self.pending.pop(proposal_id)

        payload_to_use = copy.deepcopy(
            final_payload if final_payload is not None else checkpoint.proposal.payload
        )
        if redact_pii and checkpoint.proposal.pii_fields:
            payload_to_use = redact_fields(payload_to_use, checkpoint.proposal.pii_fields)
            if status == DecisionStatus.HUMAN_APPROVED:
                status = DecisionStatus.HUMAN_MODIFIED

        receipt = self._record_receipt(
            checkpoint.proposal,
            checkpoint.risk_score,
            checkpoint.risk_reasons,
            status,
            payload_to_use,
            human_note or f"Resolved as {status.value}",
        )
        if status == DecisionStatus.HUMAN_VETOED:
            return receipt, None
        if checkpoint.tool_fn is None:
            return receipt, None
        return receipt, checkpoint.tool_fn(payload_to_use)

    def execute(
        self,
        proposal: ToolProposal,
        tool_fn: Callable[[Dict[str, Any]], Any],
        human_reviewer: Optional[
            Callable[[ToolProposal, int, List[str]], Tuple[DecisionStatus, Dict[str, Any], str]]
        ] = None,
    ) -> Tuple[ConsentReceipt, Optional[Any]]:
        risk_score, reasons = self.evaluate_risk(proposal)
        needs_human = self.requires_human_checkpoint(proposal, risk_score)

        if not needs_human:
            status = DecisionStatus.AUTO_APPROVED
            final_payload = copy.deepcopy(proposal.payload)
            note = "Auto-approved under active AgencyPolicy"
        else:
            if human_reviewer is None:
                raise RuntimeError(
                    f"Human checkpoint required for '{proposal.tool_name}' (risk={risk_score}), "
                    "but no human_reviewer callback was provided."
                )
            status, final_payload, note = human_reviewer(proposal, risk_score, reasons)

        receipt = self._record_receipt(
            proposal, risk_score, reasons, status, final_payload, note
        )

        if status == DecisionStatus.HUMAN_VETOED:
            return receipt, None

        result = tool_fn(final_payload)
        return receipt, result

    def protect(
        self,
        tool_name: Optional[str] = None,
        purpose: str = "",
        reversibility: Reversibility = Reversibility.REVERSIBLE_WRITE,
        agent_id: str = "wrapped_agent",
        confidence: float = 0.90,
        human_reviewer: Optional[
            Callable[[ToolProposal, int, List[str]], Tuple[DecisionStatus, Dict[str, Any], str]]
        ] = None,
    ) -> Callable[[Callable[[Dict[str, Any]], Any]], Callable[[Dict[str, Any]], Tuple[ConsentReceipt, Optional[Any]]]]:
        """Decorator to wrap any `fn(payload: dict) -> Any` with AgencyGate enforcement."""

        def decorator(
            fn: Callable[[Dict[str, Any]], Any],
        ) -> Callable[[Dict[str, Any]], Tuple[ConsentReceipt, Optional[Any]]]:
            @functools.wraps(fn)
            def wrapper(payload: Dict[str, Any]) -> Tuple[ConsentReceipt, Optional[Any]]:
                prop = ToolProposal(
                    proposal_id=f"prop_{uuid.uuid4().hex[:8]}",
                    agent_id=agent_id,
                    tool_name=tool_name or fn.__name__,
                    purpose=purpose or (fn.__doc__ or "").strip() or f"Execute {fn.__name__}",
                    payload=payload,
                    reversibility=reversibility,
                    confidence=confidence,
                )
                return self.execute(prop, fn, human_reviewer=human_reviewer)

            return wrapper

        return decorator

    def verify_ledger_integrity(self) -> bool:
        expected_prev = "GENESIS"
        for entry in self.ledger:
            if entry.prev_hash != expected_prev:
                return False
            if entry.compute_hash() != entry.entry_hash:
                return False
            expected_prev = entry.entry_hash
        return True

    def export_ledger_json(self) -> str:
        return json.dumps([asdict(r) for r in self.ledger], indent=2, default=str)

    def reset(self) -> None:
        self.ledger.clear()
        self.pending.clear()
        if self.ledger_path and self.ledger_path.exists():
            self.ledger_path.unlink()
