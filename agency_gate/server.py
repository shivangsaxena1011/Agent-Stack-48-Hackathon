"""
Zero-dependency Live HTTP Server & API for AgencyGate.
Connects the interactive Co-Pilot Console (prototype.html) to the real Python AgencyGate middleware.
Run: python -m agency_gate.server --port 8765
"""

from __future__ import annotations

import argparse
import json
import threading
import uuid
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from .core import AgencyGate, AgencyPolicy, DecisionStatus, Reversibility, ToolProposal
from .tools import TOOL_REGISTRY


def create_server_state(ledger_path: Optional[Path] = None) -> Dict[str, Any]:
    return {
        "gate": AgencyGate(AgencyPolicy.from_preset("balanced"), ledger_path=ledger_path),
        "lock": threading.Lock(),
    }


def make_handler(state: Dict[str, Any], html_path: Path) -> type[BaseHTTPRequestHandler]:
    class AgencyGateHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload, default=str, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            return json.loads(raw) if raw.strip() else {}

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/index.html", "/prototype.html"):
                if not html_path.exists():
                    self._send_json(404, {"error": "prototype.html not found"})
                    return
                content = html_path.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
                return

            gate: AgencyGate = state["gate"]
            lock: threading.Lock = state["lock"]

            if self.path == "/api/state":
                with lock:
                    self._send_json(
                        200,
                        {
                            "policy": asdict(gate.policy),
                            "pending": [cp.to_public_dict() for cp in gate.pending.values()],
                            "ledger": [asdict(r) for r in gate.ledger],
                            "integrity_valid": gate.verify_ledger_integrity(),
                            "tools": [
                                {
                                    "name": spec.name,
                                    "description": spec.description,
                                    "reversibility": spec.reversibility.value,
                                    "track": spec.track,
                                }
                                for spec in TOOL_REGISTRY.values()
                            ],
                        },
                    )
                return

            if self.path == "/api/verify":
                with lock:
                    self._send_json(
                        200,
                        {
                            "integrity_valid": gate.verify_ledger_integrity(),
                            "receipt_count": len(gate.ledger),
                        },
                    )
                return

            self._send_json(404, {"error": f"Unknown endpoint: {self.path}"})

        def do_POST(self) -> None:  # noqa: N802
            gate: AgencyGate = state["gate"]
            lock: threading.Lock = state["lock"]

            try:
                body = self._read_json_body()
            except json.JSONDecodeError as exc:
                self._send_json(400, {"error": f"Invalid JSON: {exc}"})
                return

            if self.path == "/api/policy":
                with lock:
                    if "preset" in body:
                        gate.policy = AgencyPolicy.from_preset(str(body["preset"]))
                    else:
                        gate.policy = AgencyPolicy(
                            name=str(body.get("name", gate.policy.name)),
                            risk_threshold=int(body.get("risk_threshold", gate.policy.risk_threshold)),
                            require_consent_for_pii=bool(
                                body.get("require_consent_for_pii", gate.policy.require_consent_for_pii)
                            ),
                            require_consent_for_irreversible=bool(
                                body.get(
                                    "require_consent_for_irreversible",
                                    gate.policy.require_consent_for_irreversible,
                                )
                            ),
                            min_confidence_for_auto=float(
                                body.get("min_confidence_for_auto", gate.policy.min_confidence_for_auto)
                            ),
                        )
                    self._send_json(200, {"policy": asdict(gate.policy)})
                return

            if self.path == "/api/propose":
                tool_name = str(body.get("tool_name", ""))
                if not tool_name:
                    self._send_json(400, {"error": "tool_name is required"})
                    return

                spec = TOOL_REGISTRY.get(tool_name)
                if spec is not None:
                    rev_raw = body.get("reversibility", spec.reversibility.value)
                    purpose = str(body.get("purpose") or spec.description)
                    handler = spec.handler
                else:
                    rev_raw = body.get("reversibility")
                    if not rev_raw:
                        self._send_json(400, {"error": f"Unknown tool_name: {tool_name}"})
                        return
                    purpose = str(body.get("purpose") or f"Execute {tool_name}")

                    def handler(p: Dict[str, Any], _t: str = tool_name) -> Dict[str, Any]:
                        return {"status": "executed", "tool": _t, "submitted_payload": p}

                proposal = ToolProposal(
                    proposal_id=str(body.get("proposal_id") or f"prop_{uuid.uuid4().hex[:8]}"),
                    agent_id=str(body.get("agent_id", "copilot_ui_agent")),
                    tool_name=tool_name,
                    purpose=purpose,
                    payload=dict(body.get("payload") or {}),
                    reversibility=Reversibility(rev_raw),
                    confidence=float(body.get("confidence", 0.90)),
                    contains_pii=bool(body.get("contains_pii", False)),
                    pii_fields=list(body.get("pii_fields") or []),
                )
                with lock:
                    receipt, result, checkpoint = gate.propose(proposal, handler)
                    if checkpoint is not None:
                        self._send_json(
                            200,
                            {
                                "status": DecisionStatus.PENDING_HUMAN.value,
                                "checkpoint": checkpoint.to_public_dict(),
                            },
                        )
                    else:
                        assert receipt is not None
                        self._send_json(
                            200,
                            {
                                "status": receipt.status.value,
                                "receipt": asdict(receipt),
                                "result": result,
                                "integrity_valid": gate.verify_ledger_integrity(),
                            },
                        )
                return

            if self.path == "/api/decide":
                proposal_id = str(body.get("proposal_id", ""))
                decision = str(body.get("decision", "veto"))
                human_note = str(body.get("human_note", ""))
                modified_payload = body.get("modified_payload")

                if decision == "veto":
                    status = DecisionStatus.HUMAN_VETOED
                    redact = False
                elif decision == "redact_and_approve":
                    status = DecisionStatus.HUMAN_MODIFIED
                    redact = True
                elif decision == "modify":
                    status = DecisionStatus.HUMAN_MODIFIED
                    redact = False
                else:
                    status = DecisionStatus.HUMAN_APPROVED
                    redact = False

                with lock:
                    try:
                        receipt, result = gate.resolve_pending(
                            proposal_id=proposal_id,
                            status=status,
                            final_payload=modified_payload,
                            human_note=human_note,
                            redact_pii=redact,
                        )
                    except KeyError as exc:
                        self._send_json(404, {"error": str(exc)})
                        return

                    self._send_json(
                        200,
                        {
                            "status": receipt.status.value,
                            "receipt": asdict(receipt),
                            "result": result,
                            "integrity_valid": gate.verify_ledger_integrity(),
                        },
                    )
                return

            if self.path == "/api/reset":
                with lock:
                    gate.reset()
                    self._send_json(200, {"ok": True})
                return

            self._send_json(404, {"error": f"Unknown endpoint: {self.path}"})

    return AgencyGateHandler


def run_server(port: int = 8765, ledger_path: Optional[Path] = None) -> None:
    package_root = Path(__file__).resolve().parent.parent
    html_path = package_root / "prototype.html"
    state = create_server_state(ledger_path=ledger_path)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state, html_path))
    print(f"AgencyGate Live Console running at http://127.0.0.1:{port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AgencyGate server.")
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run AgencyGate Live Co-Pilot Server")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--ledger", type=str, default=None, help="Optional JSONL ledger path")
    args = parser.parse_args()
    run_server(port=args.port, ledger_path=Path(args.ledger) if args.ledger else None)
