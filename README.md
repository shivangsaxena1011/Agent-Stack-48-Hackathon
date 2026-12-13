# AgencyGate — Human+Tech Week Prototype

**Tagline:** *Preserving human agency at every AI agent decision boundary.*

## 01 / DEFINE — The Problem
Autonomous AI agents are increasingly capable of calling external APIs, submitting forms, and sharing personal data. In high-stakes domains—healthcare navigation, municipal services, and career transitions—silent autonomy creates three failures:
1. **Opaque Actions:** Users cannot inspect or edit what an agent is about to send before it leaves their device.
2. **All-or-Nothing Control:** Users either micromanage every prompt or grant blank-check tool access.
3. **Zero Accountability:** When an agent acts on low confidence or sensitive PII, there is no verifiable audit trail of consent.

## 02 / BUILD — The Solution
**AgencyGate** is a zero-dependency **Human-in-the-Loop Consent & Policy Middleware**, **MCP stdio server**, and **Live Co-Pilot Web Console**:
- **Deterministic Risk & Agency Gate (`agency_gate/core.py`):** Scores every proposed tool call (`0–100`) using *Reversibility*, *PII Sensitivity*, and *Model Confidence*. Supports `@gate.protect(...)` decorators and persistent JSONL ledgers.
- **Automatic PII Scanner (`agency_gate/pii.py`):** Inspects nested payloads for emails, phone numbers, Aadhaar/SSN-like IDs, and sensitive keys even if the agent omits `contains_pii=True`.
- **MCP Stdio Server (`agency_gate/mcp_server.py`):** JSON-RPC 2.0 MCP server exposing Human+Tech Week domain tools (`agency_gate/tools.py`) plus `agencygate_resolve_checkpoint` and `agencygate_verify_ledger`.
- **Live HTTP Server & Console (`agency_gate/server.py` + `prototype.html`):** Connects the interactive Co-Pilot UI directly to the Python `AgencyGate` backend (`/api/propose`, `/api/decide`, `/api/policy`, `/api/verify`, `/api/reset`) with graceful offline demo fallback.

## 03 / DEMONSTRATE — Quick Start
Run the unit tests (8 tests covering core gate, auto-PII scanner, decorator, persistent ledger, MCP server, and HTTP API):
```bash
python -m unittest discover -s tests -v
```

Run the CLI demo agent:
```bash
python -m agency_gate.demo_agent
```

Launch the Live Co-Pilot Web Console (connected to the Python backend):
```bash
python -m agency_gate.server --port 8765
```
Then open `http://127.0.0.1:8765` in your browser.

Run the MCP stdio server:
```bash
python -m agency_gate.mcp_server
```
