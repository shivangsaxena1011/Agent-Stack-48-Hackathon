"""
Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC 2.0 server for AgencyGate.
Run: python -m agency_gate.mcp_server
"""

from __future__ import annotations

import json
import sys
import uuid
from typing import Any, Dict, Optional

from .core import AgencyGate, AgencyPolicy, DecisionStatus, ToolProposal
from .tools import TOOL_REGISTRY

PROTOCOL_VERSION = "2024-11-05"


class AgencyGateMCPServer:
    def __init__(self, gate: Optional[AgencyGate] = None) -> None:
        self.gate = gate or AgencyGate(AgencyPolicy.from_preset("balanced"))

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method = msg.get("method")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return self._ok(
                msg_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agency-gate-mcp", "version": "0.2.0"},
                },
            )

        if method == "tools/list":
            tools = [
                {
                    "name": spec.name,
                    "description": f"[{spec.track}] {spec.description}",
                    "inputSchema": spec.input_schema,
                }
                for spec in TOOL_REGISTRY.values()
            ]
            tools.extend(
                [
                    {
                        "name": "agencygate_resolve_checkpoint",
                        "description": "Human-in-the-loop resolution for a pending AgencyGate proposal (approve, redact_and_approve, or veto).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "proposal_id": {"type": "string"},
                                "decision": {
                                    "type": "string",
                                    "enum": ["approve", "redact_and_approve", "veto"],
                                },
                                "human_note": {"type": "string"},
                            },
                            "required": ["proposal_id", "decision"],
                        },
                    },
                    {
                        "name": "agencygate_verify_ledger",
                        "description": "Verify the SHA-256 hash chain integrity of the AgencyGate consent ledger.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ]
            )
            return self._ok(msg_id, {"tools": tools})

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            return self._ok(msg_id, self._call_tool(tool_name, arguments))

        if msg_id is not None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return None

    def _call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name == "agencygate_verify_ledger":
            valid = self.gate.verify_ledger_integrity()
            return self._text_result(
                {
                    "integrity_valid": valid,
                    "receipt_count": len(self.gate.ledger),
                    "pending_count": len(self.gate.pending),
                }
            )

        if tool_name == "agencygate_resolve_checkpoint":
            proposal_id = arguments.get("proposal_id", "")
            decision = arguments.get("decision", "veto")
            human_note = arguments.get("human_note", "")
            if proposal_id not in self.gate.pending:
                return self._text_result(
                    {"error": f"No pending checkpoint for proposal_id='{proposal_id}'"},
                    is_error=True,
                )
            if decision == "veto":
                status = DecisionStatus.HUMAN_VETOED
                redact = False
            elif decision == "redact_and_approve":
                status = DecisionStatus.HUMAN_MODIFIED
                redact = True
            else:
                status = DecisionStatus.HUMAN_APPROVED
                redact = False

            receipt, result = self.gate.resolve_pending(
                proposal_id=proposal_id,
                status=status,
                human_note=human_note or f"MCP human decision: {decision}",
                redact_pii=redact,
            )
            return self._text_result(
                {
                    "status": receipt.status.value,
                    "receipt_id": receipt.receipt_id,
                    "entry_hash": receipt.entry_hash,
                    "tool_result": result,
                }
            )

        if tool_name not in TOOL_REGISTRY:
            return self._text_result({"error": f"Unknown tool: {tool_name}"}, is_error=True)

        spec = TOOL_REGISTRY[tool_name]
        confidence = float(arguments.pop("_confidence", 0.88)) if isinstance(arguments, dict) else 0.88
        proposal = ToolProposal(
            proposal_id=f"prop_{uuid.uuid4().hex[:8]}",
            agent_id="mcp_client",
            tool_name=spec.name,
            purpose=spec.description,
            payload=dict(arguments),
            reversibility=spec.reversibility,
            confidence=confidence,
        )
        receipt, result, checkpoint = self.gate.propose(proposal, spec.handler)
        if checkpoint is not None:
            return self._text_result(
                {
                    "status": DecisionStatus.PENDING_HUMAN.value,
                    "message": "Human consent checkpoint required before execution.",
                    "checkpoint": checkpoint.to_public_dict(),
                    "next_action": "Call agencygate_resolve_checkpoint with proposal_id and decision (approve | redact_and_approve | veto).",
                }
            )

        assert receipt is not None
        return self._text_result(
            {
                "status": receipt.status.value,
                "receipt_id": receipt.receipt_id,
                "entry_hash": receipt.entry_hash,
                "tool_result": result,
            }
        )

    @staticmethod
    def _ok(msg_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _text_result(data: Dict[str, Any], is_error: bool = False) -> Dict[str, Any]:
        return {
            "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
            "isError": is_error,
        }


def run_stdio_server() -> None:
    server = AgencyGateMCPServer()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        response = server.handle_message(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    run_stdio_server()
