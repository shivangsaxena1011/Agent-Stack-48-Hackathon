"""
One-click launcher for the AgencyGate Live Co-Pilot Console.
Run: python run_demo.py
"""

from __future__ import annotations

import threading
import time
import webbrowser

from agency_gate.server import run_server


def main() -> None:
    port = 8765

    def open_browser() -> None:
        time.sleep(0.8)
        webbrowser.open(f"http://127.0.0.1:{port}")

    threading.Thread(target=open_browser, daemon=True).start()
    run_server(port=port)


if __name__ == "__main__":
    main()
