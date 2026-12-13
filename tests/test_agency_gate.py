import json
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from agency_gate import (
    AgencyGate,
    AgencyPolicy,
    DecisionStatus,
    Reversibility,
    ToolProposal,
    redact_fields,
    scan_payload_for_pii,
)
from agency_gate.mcp_server import AgencyGateMCPServer
from agency_gate.server import create_server_state, make_handler


class TestAgencyGate(unittest.TestCase):
    def test_low_risk_read_auto_approves(self):
        gate = AgencyGate(AgencyPolicy(risk_threshold=45))
        prop = ToolProposal(
            proposal_id="p1",
            agent_id="agent_1",
            tool_name="lookup_schedule",
            purpose="Check public transit schedule",
            payload={"route": "BRTS-1"},
            reversibility=Reversibility.READ_ONLY,
            confidence=0.95,
            contains_pii=False,
        )
        receipt, out = gate.execute(prop, lambda p: {"ok": True, "route": p["route"]})
        self.assertEqual(receipt.status, DecisionStatus.AUTO_APPROVED)
        self.assertEqual(out["route"], "BRTS-1")
        self.assertTrue(gate.verify_ledger_integrity())

    def test_pii_triggers_human_checkpoint_and_allows_redaction(self):
        gate = AgencyGate(AgencyPolicy(risk_threshold=45, require_consent_for_pii=True))
        prop = ToolProposal(
            proposal_id="p2",
            agent_id="agent_1",
            tool_name="submit_aid_form",
            purpose="Submit municipal aid request",
            payload={"name": "Priya", "aadhaar": "1234-5678-9012"},
            reversibility=Reversibility.IRREVERSIBLE_EXTERNAL,
            confidence=0.90,
            contains_pii=True,
            pii_fields=["aadhaar"],
        )

        def reviewer(p, risk, reasons):
            cleaned = dict(p.payload)
            cleaned["aadhaar"] = "REDACTED"
            return DecisionStatus.HUMAN_MODIFIED, cleaned, "Redacted ID"

        receipt, out = gate.execute(prop, lambda p: p, reviewer)
        self.assertEqual(receipt.status, DecisionStatus.HUMAN_MODIFIED)
        self.assertEqual(out["aadhaar"], "REDACTED")
        self.assertTrue(gate.verify_ledger_integrity())

    def test_human_veto_blocks_tool_execution(self):
        gate = AgencyGate()
        executed = {"called": False}

        def side_effect(p):
            executed["called"] = True
            return p

        prop = ToolProposal(
            proposal_id="p3",
            agent_id="agent_1",
            tool_name="share_profile",
            purpose="Share resume with external recruiter",
            payload={"email": "user@example.com"},
            reversibility=Reversibility.IRREVERSIBLE_EXTERNAL,
            confidence=0.60,
            contains_pii=True,
            pii_fields=["email"],
        )
        receipt, out = gate.execute(
            prop,
            side_effect,
            lambda p, r, rs: (DecisionStatus.HUMAN_VETOED, p.payload, "User declined sharing"),
        )
        self.assertEqual(receipt.status, DecisionStatus.HUMAN_VETOED)
        self.assertIsNone(out)
        self.assertFalse(executed["called"])
        self.assertTrue(gate.verify_ledger_integrity())

    def test_tampered_ledger_fails_integrity_check(self):
        gate = AgencyGate()
        prop = ToolProposal(
            proposal_id="p4",
            agent_id="agent_1",
            tool_name="read_faq",
            purpose="Read FAQ",
            payload={},
            reversibility=Reversibility.READ_ONLY,
            confidence=0.99,
        )
        gate.execute(prop, lambda p: "faq")
        self.assertTrue(gate.verify_ledger_integrity())
        gate.ledger[0].human_note = "TAMPERED"
        self.assertFalse(gate.verify_ledger_integrity())

    def test_auto_pii_scanner_catches_undeclared_pii(self):
        gate = AgencyGate(AgencyPolicy(risk_threshold=45, require_consent_for_pii=True))
        # Agent omits contains_pii=True on a read-only call, but payload has email & phone
        prop = ToolProposal(
            proposal_id="p5",
            agent_id="untrusted_agent",
            tool_name="search_directory",
            purpose="Lookup contact",
            payload={"contact": "alice@example.org", "nested": {"mobile": "+91-9876543210"}},
            reversibility=Reversibility.READ_ONLY,
            confidence=0.95,
            contains_pii=False,
        )
        receipt, out, checkpoint = gate.propose(prop, lambda p: p)
        self.assertIsNone(receipt)
        self.assertIsNone(out)
        self.assertIsNotNone(checkpoint)
        self.assertTrue(prop.contains_pii)
        self.assertIn("contact", prop.detected_pii_fields)
        self.assertIn("nested.mobile", prop.detected_pii_fields)

    def test_protect_decorator_and_persistent_ledger(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ledger_file = Path(tmpdir) / "ledger.jsonl"
            gate = AgencyGate(AgencyPolicy.from_preset("balanced"), ledger_path=ledger_file)

            @gate.protect(reversibility=Reversibility.READ_ONLY, confidence=0.96)
            def get_transit(payload):
                return {"route": payload["route"], "eta": 5}

            receipt, out = get_transit({"route": "BRTS-2"})
            self.assertEqual(receipt.status, DecisionStatus.AUTO_APPROVED)
            self.assertEqual(out["eta"], 5)
            self.assertTrue(ledger_file.exists())

            reloaded = AgencyGate(ledger_path=ledger_file)
            self.assertEqual(len(reloaded.ledger), 1)
            self.assertTrue(reloaded.verify_ledger_integrity())

    def test_mcp_server_flow(self):
        server = AgencyGateMCPServer()
        init_resp = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "agency-gate-mcp")

        list_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertIn("search_public_clinics", tool_names)
        self.assertIn("agencygate_resolve_checkpoint", tool_names)

        # Low-risk read auto-approves
        read_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "search_public_clinics", "arguments": {"city": "Bhopal"}},
            }
        )
        read_data = json.loads(read_resp["result"]["content"][0]["text"])
        self.assertEqual(read_data["status"], "auto_approved")

        # High-risk PII call pauses at human checkpoint, then resolves with redaction
        gated_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "book_clinic_appointment",
                    "arguments": {
                        "clinic": "Bhopal CHC",
                        "patient_name": "Aarav",
                        "phone": "+91-9876543210",
                    },
                },
            }
        )
        gated_data = json.loads(gated_resp["result"]["content"][0]["text"])
        self.assertEqual(gated_data["status"], "pending_human")
        prop_id = gated_data["checkpoint"]["proposal_id"]

        resolve_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "agencygate_resolve_checkpoint",
                    "arguments": {"proposal_id": prop_id, "decision": "redact_and_approve"},
                },
            }
        )
        resolve_data = json.loads(resolve_resp["result"]["content"][0]["text"])
        self.assertEqual(resolve_data["status"], "human_modified")
        self.assertEqual(resolve_data["tool_result"]["submitted_payload"]["phone"], "REDACTED_BY_USER")

    def test_http_server_api_end_to_end(self):
        html_path = Path(__file__).resolve().parent.parent / "prototype.html"
        state = create_server_state()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state, html_path))
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            def post(path, data):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=json.dumps(data).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req, timeout=5) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            propose_res = post(
                "/api/propose",
                {
                    "proposal_id": "http_p1",
                    "tool_name": "submit_municipal_aid",
                    "payload": {"program": "Housing", "aadhaar": "1234-5678-9012"},
                    "confidence": 0.90,
                },
            )
            self.assertEqual(propose_res["status"], "pending_human")

            decide_res = post(
                "/api/decide",
                {
                    "proposal_id": "http_p1",
                    "decision": "redact_and_approve",
                    "human_note": "Redacted Aadhaar in UI",
                },
            )
            self.assertEqual(decide_res["status"], "human_modified")
            self.assertEqual(decide_res["result"]["submitted_payload"]["aadhaar"], "REDACTED_BY_USER")
            self.assertEqual(decide_res["receipt"]["redacted_fields"], ["aadhaar"])
            self.assertTrue(decide_res["integrity_valid"])

            # Also verify unregistered UI scenario tool with explicit reversibility
            ui_res = post(
                "/api/propose",
                {
                    "proposal_id": "ui_step_1",
                    "tool_name": "check_opd_availability",
                    "reversibility": "read_only",
                    "payload": {"clinic": "Bhopal CHC"},
                    "confidence": 0.92,
                },
            )
            self.assertEqual(ui_res["status"], "auto_approved")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_pii_list_index_redaction_and_no_short_id_false_positive(self):
        payload = {
            "batch_id": "2026-0815",
            "contacts": [{"email": "bob@example.com", "tag": "primary"}],
        }
        detected = scan_payload_for_pii(payload)
        self.assertEqual(detected, ["contacts[0].email"])
        cleaned = redact_fields(payload, detected)
        self.assertEqual(cleaned["contacts"][0]["email"], "REDACTED_BY_USER")
        self.assertEqual(cleaned["batch_id"], "2026-0815")


if __name__ == "__main__":
    unittest.main()
