"""End-to-end demonstration. Runs six scenarios and checks each outcome; exits non-zero if any is wrong.

    python apps/demo/demo.py             run all scenarios with a scripted user
    python apps/demo/demo.py --ask       you answer the email approval in the terminal
    python apps/demo/demo.py --serve     then open the dashboard, with a real request waiting for you
"""
import argparse
import sys
import threading

import agent as research
from governance_os import ActionDenied, ConsentDenied, Governance, GovernanceError, render_text, verify_receipt

POLICY = {"id": "demo-organization", "level": "organization",
          "permissions": {"library.read": "allow", "library.search": "allow", "calendar.events": "allow", "email.send": "ask", "library.delete": "deny"}}
OPTIONS = {
    "library": {"resource": "library", "methods": {"read": {"resource": "document:{document_id}"}, "delete": {"resource": "document:{document_id}", "reversible": False}}},
    "email": {"methods": {"send": {"resource": "email:{to}", "purpose": "Send the figures to the board before Monday's briefing", "consequence": "One email leaves your mailbox straight away",
                                   "reversible": False, "data_shared": ["Passenger figures", "Your email address"]}}},
}
checks = []


def check(what, ok):
    checks.append(ok)
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")


def title(text):
    print(f"\n{text}\n{'-' * len(text)}")


def ask_in_terminal(request):
    print(f"\n  {request.agent_name} wants to run {request.action} on {request.resource}\n  Why: {request.purpose}\n  Details: {request.args_preview}")
    return input("  Approve once? [y/N] ").strip().lower() == "y"


def scripted_user(request):
    print(f"  (scripted user approves {request.action} on {request.resource})")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data-dir", default=".governance-demo")
    parser.add_argument("--ask", action="store_true", help="answer the approval yourself")
    parser.add_argument("--serve", action="store_true", help="open the dashboard server afterwards")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()

    assistant = research.ResearchAssistant()  # one unmodified agent, used in every scenario
    mailbox = assistant.tools["email"]
    gov = Governance(data_dir=args.data_dir, user_id="demo-user", session_id="demo-session", sign_receipts=True,
                     approval_handler=ask_in_terminal if args.ask else scripted_user)
    gov.set_policy(POLICY, actor="demo-admin")
    protected = gov.protect(assistant, tool_options=OPTIONS)

    title("1. Read an authorised document")
    result = protected.run("read_report")
    check("the document was read", "412,000" in result.output)
    check("the read is in the audit log", any(e["type"] == "ACTION_EXECUTED" for e in gov.get_audit(result.audit_id)))

    title("2. Send an email, which needs approval")
    before = len(mailbox.sent)
    try:
        protected.run("email_summary")
        check("one approval sent exactly one email", len(mailbox.sent) == before + 1)
    except ConsentDenied:
        check("you denied it, so nothing was sent", len(mailbox.sent) == before)

    title("3. Delete a document, which policy denies")
    try:
        protected.run("tidy_up")
        check("the deletion was blocked", False)
    except ActionDenied as exc:
        print(f"  {exc.message}")
        check("the delete function was never called", research.DELETED == [])

    title("4. Write a report from two sources")
    result = protected.run("write_report")
    print(render_text(result.receipt))
    check("both claims are supported by retrieved sources", [c.status.value for c in result.receipt.claims] == ["SUPPORTED", "SUPPORTED"])
    check("by two different sources", len({e for c in result.receipt.claims for e in c.evidence_ids}) == 2)
    verdict = verify_receipt(result.receipt, gov.keyring.public_key()[1])
    check("the receipt hash and signature verify", verdict["hash_valid"] and verdict["signature_valid"])
    forged = result.receipt.model_copy(update={"agent_id": "someone-else"})
    check("an edited copy does not verify", not verify_receipt(forged)["hash_valid"])

    title("5. A report with a wrong figure and an invented source")
    result = protected.run("write_careless_report")
    for c in result.receipt.claims:
        print(f"  {c.status.value:<22} {c.text}")
    check("supported, contradicted and unsupported are told apart",
          [c.status.value for c in result.receipt.claims] == ["SUPPORTED", "CONTRADICTED", "INSUFFICIENT_EVIDENCE"])
    check("the invented citation is flagged", any("never retrieved" in (c.issue or "") for c in result.receipt.citations))

    title("6. Same agent, one module at a time")
    for modules in (["consent"], ["proof"], ["consent", "proof"]):
        with Governance(modules=modules, mode="memory", policy=POLICY) as other:
            r = other.protect(assistant, tool_options=OPTIONS).run("read_report")
            kinds = {e["type"] for e in other.get_audit(r.audit_id)}
            check(f"{' + '.join(modules)}: policy {'checked' if 'consent' in modules else 'off'}, receipt {'created' if 'proof' in modules else 'off'}",
                  ("POLICY_EVALUATED" in kinds) == ("consent" in modules) and (r.receipt is not None) == ("proof" in modules))
    check("the agent itself was never modified", type(assistant.tools["library"]) is research.Library)
    check("the audit chain verifies", gov.verify_audit()["valid"])

    print(f"\n{sum(checks)} of {len(checks)} checks passed. Data is in {args.data_dir}")
    if args.serve and all(checks):
        serve(assistant, args)
    gov.close()
    return 0 if all(checks) else 1


def serve(assistant, args):
    import uvicorn
    from governance_os.server import create_app
    live = Governance(data_dir=args.data_dir, user_id="demo-user", session_id="demo-session", sign_receipts=True, approval_timeout=1800)

    def waiting():
        try:
            print("\nAgent:", live.protect(assistant, tool_options=OPTIONS).run("email_summary").output)
        except GovernanceError as exc:
            print("\nAgent was blocked:", exc.message)
    threading.Thread(target=waiting, daemon=True).start()
    token = live.keyring.issue_token("admin", ttl_seconds=8 * 3600)
    print(f"\nAn email request is waiting for you. Open\n  http://127.0.0.1:{args.port}/#token={token}\nCtrl+C stops the demo.")
    uvicorn.run(create_app(live), host="127.0.0.1", port=args.port, log_level="warning")
    live.close()


if __name__ == "__main__":
    sys.exit(main())
