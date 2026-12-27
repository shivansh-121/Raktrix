"""CLI entrypoint for running the Raktrix Customer Security Agent locally."""

import argparse
import json
from pathlib import Path

from raktrix_agent.client import CustomerSecurityAgent
from raktrix_agent.scanner import run_local_scan


def main() -> None:
    parser = argparse.ArgumentParser(description="Raktrix Customer-Side Security Agent")
    parser.add_argument("--url", required=True, help="Control plane API v1 base URL")
    parser.add_argument("--enroll-token", required=True, help="Single-use enrollment token")
    parser.add_argument("--name", default="customer-agent", help="Agent display name")
    parser.add_argument("--state-dir", default="./.raktrix_agent_state", help="Local state folder")
    parser.add_argument("--scan-path", help="Optional local repository path to scan and report")
    parser.add_argument("--repo-name", help="Optional repository owner/name label")
    args = parser.parse_args()

    agent = CustomerSecurityAgent(
        control_plane_url=args.url,
        state_dir=Path(args.state_dir),
        agent_name=args.name,
    )
    enrolled = agent.enroll(args.enroll_token)
    output: dict = {"enrolled_agent_id": enrolled["agent_id"]}

    if args.scan_path:
        scan_result = run_local_scan(Path(args.scan_path), agent.approved_config)
        output["scanner_status"] = scan_result["scanner_status"]
        if scan_result["findings"]:
            ingest_res = agent.ship_findings(
                scan_result["findings"],
                repository_full_name=args.repo_name,
            )
            output["ingest"] = ingest_res
        else:
            output["ingest"] = {"accepted": True, "received": 0}

    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
