"""CLI entrypoint for Autonomous Agentic SOC Platform."""
from __future__ import annotations

import argparse
import json
import webbrowser
from pathlib import Path

from soc_agent.models import normalize_crowdstrike_alert, sample_crowdstrike_alerts
from soc_agent.orchestrator import SOCOrchestrator
from soc_agent.server import start_server
from soc_agent.store import SOCStore


def main() -> None:
    parser = argparse.ArgumentParser(prog="soc-agent", description="Autonomous Agentic SOC Platform for CrowdStrike")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_srv = sub.add_parser("serve", help="Start the Agentic SOC REST/SSE API and Dashboard")
    p_srv.add_argument("--port", type=int, default=8800)
    p_srv.add_argument("--data-dir", type=Path, default=Path("data"))
    p_srv.add_argument("--no-browser", action="store_true")

    p_tri = sub.add_parser("triage", help="Run synchronous CrowdStrike alert triage from a JSON file or samples")
    p_tri.add_argument("--input", type=Path, help="Path to CrowdStrike JSON alert file")
    p_tri.add_argument("--samples", action="store_true", help="Run built-in CrowdStrike Falcon sample alerts")
    p_tri.add_argument("--data-dir", type=Path, default=Path("data"))

    args = parser.parse_args()
    root_dir = Path(__file__).resolve().parents[2]
    web_dir = root_dir / "web"

    if args.cmd == "serve":
        srv = start_server(args.data_dir, web_dir, port=args.port)
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        print(f"Autonomous Agentic SOC Dashboard & API running at: {url}")
        print(f"CrowdStrike Webhook Endpoint: POST {url}api/ingest/crowdstrike")
        if not args.no_browser:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down Autonomous SOC Agent...")
            srv.server_close()

    elif args.cmd == "triage":
        store = SOCStore(args.data_dir)
        orch = SOCOrchestrator(store)
        raw_list = sample_crowdstrike_alerts() if args.samples else []
        if args.input and args.input.is_file():
            loaded = json.loads(args.input.read_text(encoding="utf-8"))
            raw_list = loaded if isinstance(loaded, list) else [loaded]
        for raw in raw_list:
            norm = normalize_crowdstrike_alert(raw)
            res = orch.run_sync(norm)
            print(
                f"[{res['alert_id']}] {res['tier']} | {res['priority']} | {res['severity'].upper()} | "
                f"{res['verdict']} ({int(res['confidence']*100)}%) — {res['title']}"
            )


if __name__ == "__main__":
    main()
