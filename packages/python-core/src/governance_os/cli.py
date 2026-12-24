"""Command line: dashboard, approvals, policy, receipts and audit checks."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .errors import GovernanceError
from .models import ApprovalDecision, Principal
from .proof.receipts import render_text
from .runtime import Governance


def main(argv: Optional[List[str]] = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--data-dir", default=".governance", help="where the database and keys live (default: .governance)")
    p = argparse.ArgumentParser(prog="governance-os", description="Consent and evidence for AI agents.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name: str, help: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, help=help, parents=[common])
    s = add("serve", "run the local API and dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.add_argument("--allow-host", action="append", default=[], help="extra Host header to accept")
    s.add_argument("--allow-origin", action="append", default=[], help="origin allowed to embed the consent UI")
    add("pending", "list requests waiting for approval")
    s = add("approve", "approve a request")
    s.add_argument("request_id")
    s.add_argument("--scope", choices=["once", "session", "duration", "persistent"], default="once")
    s.add_argument("--seconds", type=int, help="length of a duration approval")
    s = add("deny", "deny a request")
    s.add_argument("request_id")
    s.add_argument("--reason")
    add("grants", "list consent grants")
    add("revoke", "revoke a grant").add_argument("grant_id")
    add("policies", "list stored policies")
    add("set-policy", "store a policy from a JSON file").add_argument("file")
    add("delete-policy", "delete a stored policy").add_argument("policy_id")
    s = add("receipt", "print an evidence receipt")
    s.add_argument("receipt_id")
    s.add_argument("--json", action="store_true")
    add("verify-audit", "check the audit hash chain")
    add("export-audit", "print all audit events as JSON")
    s = add("token", "create a scoped API token")
    s.add_argument("role", choices=["admin", "approver", "agent"])
    s.add_argument("--user")
    s.add_argument("--agent")
    s.add_argument("--ttl", type=int, default=3600, help="seconds (default: 3600)")
    args = p.parse_args(argv)

    if args.cmd != "serve" and not Path(args.data_dir, "governance.db").exists():
        print(f"no governance database in {args.data_dir}; pass --data-dir", file=sys.stderr)
        return 2
    me = Principal(id="cli", role="admin")
    try:
        gov = Governance(data_dir=args.data_dir)
        if args.cmd == "serve":
            return _serve(gov, args)
        if args.cmd == "pending":
            for r in gov.pending_requests():
                print(f"{r.id}  {r.risk.value:<8}  {r.agent_name or r.agent_id}: {r.action} on {r.resource}  (until {r.expires_at})")
        elif args.cmd == "approve":
            _, grant, _ = gov.resolve_consent(args.request_id, ApprovalDecision.approve(args.scope, duration_seconds=args.seconds), principal=me)
            print(f"approved; grant {grant.id}")  # type: ignore[union-attr]
        elif args.cmd == "deny":
            gov.resolve_consent(args.request_id, ApprovalDecision.deny(args.reason), principal=me)
            print("denied")
        elif args.cmd == "grants":
            for g in gov.list_grants():
                print(f"{g.id}  {g.state():<8}  {g.kind.value:<10}  {g.agent_id}: {g.action} on {g.resource_scope}")
        elif args.cmd == "revoke":
            gov.revoke_consent(args.grant_id, principal=me)
            print("revoked")
        elif args.cmd == "policies":
            print(json.dumps([x for x in gov.list_policies() if x["source"] == "stored"], indent=2))
        elif args.cmd == "set-policy":
            print(f"saved as version {gov.set_policy(json.loads(Path(args.file).read_text('utf-8')), actor='cli')}")
        elif args.cmd == "delete-policy":
            gov.delete_policy(args.policy_id, actor="cli")
            print("deleted")
        elif args.cmd == "receipt":
            receipt = gov.get_receipt(args.receipt_id)
            print(receipt.model_dump_json(indent=2) if args.json else render_text(receipt))
        elif args.cmd == "verify-audit":
            result = gov.verify_audit()
            print(json.dumps(result))
            return 0 if result["valid"] else 1
        elif args.cmd == "export-audit":
            print(gov.export_audit())
        elif args.cmd == "token":
            print(gov.keyring.issue_token(args.role, user_id=args.user, agent_id=args.agent, ttl_seconds=args.ttl))
    except (GovernanceError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def _serve(gov: Governance, args: argparse.Namespace) -> int:
    try:
        import uvicorn
        from .server import create_app
    except ImportError:
        print('the server needs an extra: pip install "governance-os[server]"', file=sys.stderr)
        return 2
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: listening beyond this machine over plain HTTP. Put TLS in front and pass --allow-host.", file=sys.stderr)
    token = gov.keyring.issue_token("admin", ttl_seconds=12 * 3600)
    print(f"Dashboard: http://{args.host}:{args.port}/#token={token}\nThis link signs you in as administrator for 12 hours.", flush=True)
    uvicorn.run(create_app(gov, allowed_hosts=args.allow_host, allowed_origins=args.allow_origin),
                host=args.host, port=args.port, log_level="warning", server_header=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
