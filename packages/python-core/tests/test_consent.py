import asyncio
import threading
import time

import pytest
from conftest import types

from governance_os import (ApprovalDecision, Governance, PolicyRule, Principal, ToolSpec, tool_spec)
from governance_os.errors import *  # noqa: F403

ADMIN = Principal(id="root", role="admin")
ANN = Principal(id="ann")
ASK = {"permissions": {"*": "ask"}}


class Mail:
    name = "email"

    def __init__(self):
        self.sent, self.deleted = [], []

    def send(self, to, body="hi"):
        self.sent.append((to, body))
        return "sent"

    def delete(self, id):
        self.deleted.append(id)

    def read(self):
        return ["m1"]

    def forward(self, id):
        self.sent.append(id)


def pending(call):
    with pytest.raises(ConsentRequired) as e:
        call()
    return e.value.request_id


def test_object_tool_permissions(make):
    gov, mail = make(), Mail()
    tool = gov.protect_tool(mail, permissions={"send": "ask", "read": "allow", "delete": "deny"})
    assert tool.read() == ["m1"]
    with pytest.raises(ActionDenied):
        tool.delete("m1")
    pending(lambda: tool.send("a@b.c"))
    pending(lambda: tool.forward("m1"))  # not listed: still governed, falls back to ASK
    assert mail.sent == [] and mail.deleted == []


def test_approve_once_runs_exactly_once(make):
    gov, mail = make(user_id="ann"), Mail()
    tool = gov.protect_tool(mail)
    rid = pending(lambda: tool.send("a@b.c", "one"))
    _, grant, token = gov.resolve_consent(rid, True, principal=ANN)
    assert grant.kind.value == "once" and token
    pending(lambda: tool.send("a@b.c", "two"))  # different body, not covered
    assert tool.send("a@b.c", "one") == "sent"
    pending(lambda: tool.send("a@b.c", "one"))  # identical, but consent was used up
    assert mail.sent == [("a@b.c", "one")]


def test_deny(make):
    gov, mail = make(on_ask="wait", approval_handler=lambda r: ApprovalDecision.deny("not now")), Mail()
    tool = gov.protect_tool(mail)
    with pytest.raises(ConsentDenied, match="not now") as e:
        tool.send("a@b.c")
    assert mail.sent == []
    assert "CONSENT_DENIED" in types(gov, e.value.execution_id) and "ACTION_BLOCKED" in types(gov, e.value.execution_id)


def test_wait_for_approval_from_another_thread(make):
    gov, mail = make(on_ask="wait"), Mail()
    tool = gov.protect_tool(mail)

    def approver():
        while not gov.pending_requests():
            time.sleep(0.01)
        gov.resolve_consent(gov.pending_requests()[0].id, True, principal=ADMIN)
    t = threading.Thread(target=approver)
    t.start()
    assert tool.send("a@b.c") == "sent"
    t.join()


def test_unanswered_request_expires(make):
    gov, mail = make(on_ask="wait", approval_timeout=0.15), Mail()
    with pytest.raises(ConsentExpired):
        gov.protect_tool(mail).send("a@b.c")
    assert mail.sent == [] and gov.pending_requests() == []


def test_expired_approval_is_rejected(make):
    gov, mail = make(approval_validity=0.05), Mail()
    tool = gov.protect_tool(mail)
    gov.resolve_consent(pending(lambda: tool.send("a@b.c")), True, principal=ADMIN)
    time.sleep(0.08)
    pending(lambda: tool.send("a@b.c"))
    assert mail.sent == []


def test_session_duration_persistent_scopes(make):
    gov, mail = make(), Mail()
    tool = gov.protect_tool(mail, methods={"send": {"resource": "mailto:{to}"}})

    def send(session, to="a@b.c", agent="bot", user="ann"):
        with gov.execution(agent, user_id=user, session_id=session):
            return tool.send(to, body=str(time.time()))
    rid = pending(lambda: send("s1"))
    gov.resolve_consent(rid, ApprovalDecision.approve("session"), principal=ANN)
    send("s1"); send("s1")
    for other in (dict(session="s2"), dict(session="s1", to="x@y.z"), dict(session="s1", agent="other"), dict(session="s1", user="bob")):
        pending(lambda: send(**other))
    rid = pending(lambda: send("s2"))
    gov.resolve_consent(rid, ApprovalDecision.approve("duration", duration_seconds=1), principal=ANN)
    send("s2"); send("s3")
    rid = pending(lambda: send("s4", to="q@b.c"))
    gov.resolve_consent(rid, ApprovalDecision.approve("persistent", resource_scope="mailto:*@b.c"), principal=ANN)
    send("s9", to="other@b.c")
    pending(lambda: send("s9", to="x@evil.test"))


def test_wildcard_in_requested_resource_is_not_a_pattern(make):
    gov = make(user_id="ann", session_id="s")
    ran = []
    read = gov.protect_tool(lambda path: ran.append(path), name="read", resource="{path}")
    gov.resolve_consent(pending(lambda: read("*")), ApprovalDecision.approve("session"), principal=ANN)
    read("*")
    pending(lambda: read("secret.txt"))
    assert ran == ["*"]


def test_revocation(make):
    gov, mail = make(user_id="ann", session_id="s"), Mail()
    tool = gov.protect_tool(mail)
    _, grant, _ = gov.resolve_consent(pending(lambda: tool.send("a")), ApprovalDecision.approve("session"), principal=ANN)
    tool.send("a")
    gov.revoke_consent(grant.id, principal=ANN)
    pending(lambda: tool.send("a"))
    with pytest.raises(ConsentStateError):
        gov.revoke_consent(grant.id, principal=ANN)


def test_revoked_during_execution_is_recorded_and_next_call_blocked(make):
    gov = make(user_id="ann", session_id="s")
    box = {}

    def slow():
        if box:
            gov.revoke_consent(box["id"], principal=ANN)
        return "done"
    tool = gov.protect_tool(slow)
    box_id = gov.resolve_consent(pending(tool), ApprovalDecision.approve("session"), principal=ANN)[1].id
    box["id"] = box_id
    assert tool() == "done"
    assert any(e["metadata"].get("revoked_during_execution") for e in gov.storage.list_events(types=["ACTION_EXECUTED"]))
    pending(tool)


def test_policy_change_applies_to_waiting_and_later_calls(make):
    gov, mail = make(on_ask="wait"), Mail()
    tool = gov.protect_tool(mail)

    def tighten_then_approve():
        while not gov.pending_requests():
            time.sleep(0.01)
        gov.set_policy({"id": "p", "permissions": {"email.send": "deny"}}, actor="root")
        gov.resolve_consent(gov.pending_requests()[0].id, True, principal=ADMIN)
    t = threading.Thread(target=tighten_then_approve)
    t.start()
    with pytest.raises(ActionDenied):
        tool.send("a")
    t.join()
    gov.set_policy({"id": "p", "permissions": {"email.send": "allow"}}, actor="root")
    assert tool.send("a") == "sent"
    gov.delete_policy("p", actor="root")
    assert len(mail.sent) == 1


def test_policy_change_from_another_process_connection(make):
    a, b, mail = make(), make(), Mail()
    tool = a.protect_tool(mail)
    b.set_policy({"id": "p", "permissions": {"email.*": "allow"}}, actor="root")
    tool.send("a")
    b.set_policy({"id": "p", "permissions": {"email.*": "deny"}}, actor="root")
    with pytest.raises(ActionDenied):
        tool.send("a")


def test_resource_changed_after_approval(make):
    gov, version = make(), {"v": 1}
    ran = []
    tool = gov.protect_tool(lambda: ran.append(1), name="publish", resource="doc", resource_version=lambda: version["v"])
    rid = pending(tool)
    gov.resolve_consent(rid, True, principal=ADMIN)
    version["v"] = 2
    pending(tool)
    assert ran == []

    def approve_and_change(_):
        version["v"] += 1
        return True
    gov.approval_handler, gov.on_ask = approve_and_change, "wait"
    with pytest.raises(ApprovalInvalid, match="changed"):
        tool()
    assert ran == []


def test_arguments_cannot_change_while_waiting(make):
    seen = []
    recipients = ["ok@b.c"]

    def handler(_):
        recipients.append("evil@x.y")
        return True
    gov = make(on_ask="wait", approval_handler=handler)
    gov.protect_tool(lambda to: seen.append(list(to)), name="send")(recipients)
    assert seen == [["ok@b.c"]]


def test_opaque_arguments_are_not_interchangeable(make):
    class Thing:
        pass
    gov, one, two = make(), Thing(), Thing()
    tool = gov.protect_tool(lambda x: "ran", name="t")
    gov.resolve_consent(pending(lambda: tool(one)), True, principal=ADMIN)
    pending(lambda: tool(two))
    assert tool(one) == "ran"


def test_idempotency(make):
    gov, ran = make(policy={"default": "allow"}), []

    def pay(ref, fail=False):
        ran.append(ref)
        if fail:
            raise ValueError("declined")
        return "ok"
    tool = gov.protect_tool(pay, idempotency_key=lambda ref, **_: ref)
    tool("a")
    with pytest.raises(DuplicateExecution):
        tool("a")
    with pytest.raises(ValueError):
        tool("b", fail=True)
    tool("b")  # a definite failure releases the key
    assert ran == ["a", "b", "b"]


def test_timeout_outcome_is_unknown(make):
    gov = make(policy={"default": "allow"})
    tool = gov.protect_tool(lambda: time.sleep(0.5), name="slow", timeout=0.05, idempotency_key=lambda: "k")
    with pytest.raises(ToolTimeout):
        tool()
    assert gov.storage.list_events(types=["ACTION_FAILED"])[0]["outcome"] == "unknown"
    with pytest.raises(DuplicateExecution):  # it may have taken effect, so a retry must not run
        tool()


def test_async_tools_and_handlers(make):
    async def handler(_):
        await asyncio.sleep(0)
        return ApprovalDecision.approve()
    gov = make(on_ask="wait", approval_handler=handler)

    async def fetch(x):
        return x * 2
    tool = gov.protect_tool(fetch)
    assert asyncio.run(tool(2)) == 4

    async def bad(_):
        raise RuntimeError
    gov.approval_handler = bad
    with pytest.raises(PolicyIndeterminate):
        asyncio.run(tool(2))

    async def slow(_):
        await asyncio.sleep(5)
    gov.approval_handler, gov.approval_timeout = slow, 0.05
    with pytest.raises(ConsentExpired):
        asyncio.run(tool(3))


@pytest.mark.parametrize("handler", [lambda r: 1 / 0, lambda r: "yes", lambda r: ApprovalDecision.approve("duration"),
                                     lambda r: ApprovalDecision.approve(resource_scope="*")])
def test_broken_handler_never_approves(make, handler):
    gov, mail = make(on_ask="wait", approval_handler=handler), Mail()
    with pytest.raises(PolicyIndeterminate):
        gov.protect_tool(mail).send("a")
    assert mail.sent == [] and gov.pending_requests() == []


def test_shutdown_while_waiting_blocks(make):
    gov, mail = make(on_ask="wait"), Mail()
    tool, box = gov.protect_tool(mail), {}

    def call():
        try:
            tool.send("a")
        except GovernanceBlocked as exc:
            box["exc"] = exc
    t = threading.Thread(target=call)
    t.start()
    while not gov.storage.list_requests(status="pending"):
        time.sleep(0.01)
    gov.close()
    t.join(3)
    assert isinstance(box["exc"], GovernanceUnavailable) and mail.sent == []
    with pytest.raises(GovernanceUnavailable):
        tool.send("a")


def test_hooks_only_tighten(make):
    gov, mail = make(policy={"permissions": {"email.send": "deny", "email.read": "allow"}}), Mail()
    tool = gov.protect_tool(mail)
    gov.hooks.before_execution(lambda req: {"effect": "ALLOW"})
    with pytest.raises(ActionDenied):
        tool.send("a")
    assert tool.read()
    gov.hooks.before_execution(lambda req: {"effect": "DENY", "reason": "freeze"})
    with pytest.raises(ActionDenied, match="freeze"):
        tool.read()
    gov.hooks._before[:] = [lambda req: 1 / 0]
    with pytest.raises(PolicyIndeterminate):
        tool.read()


def test_failing_resource_resolver_blocks(make):
    gov, ran = make(policy={"default": "allow"}), []
    tool = gov.protect_tool(lambda **k: ran.append(1), name="t", resource=lambda **k: k["missing"])
    with pytest.raises(PolicyIndeterminate):
        tool()
    assert ran == []


def test_storage_failure_blocks(make):
    gov, mail = make(policy={"default": "allow"}), Mail()
    tool = gov.protect_tool(mail)
    gov.storage.close()
    with pytest.raises(GovernanceUnavailable):
        tool.send("a")
    assert mail.sent == []


def test_storage_failure_after_execution_is_not_success(make):
    gov = make(policy={"default": "allow"})

    def tool():
        gov.storage.close()
        return "effect happened"
    with pytest.raises(RecordingError) as e:
        gov.protect_tool(tool)()
    assert e.value.result == "effect happened"


def test_configuration_errors(make, tmp_path):
    for bad in (dict(modules=[]), dict(modules=["x"]), dict(mode="cloud"), dict(on_ask="allow")):
        with pytest.raises(ConfigurationError):
            Governance(**{"mode": "memory", **bad})
    gov, tool = make(), Mail()
    with pytest.raises(ConfigurationError):
        gov.protect_tool(tool, permissions={"sned": "ask"})
    with pytest.raises(ConfigurationError):
        gov.protect_tool(gov.protect_tool(tool))
    with pytest.raises(ConfigurationError):
        gov.protect_tool(len, resorce="x")


def test_incompatible_database(make, tmp_path):
    gov = make()
    gov.storage.set_meta("schema_version", "99")
    with pytest.raises(IncompatibleVersionError):
        make()


def test_tool_spec_marker(make):
    @tool_spec(action="files.read", resource="file:{path}")
    def read(path):
        return path
    gov = make(policy={"default": "deny", "rules": [{"effect": "allow", "action": "files.read", "resource": "file:pub/*"}]})
    tool = gov.protect_tool(read)
    assert tool("pub/a") == "pub/a"
    for bad in ("secret/a", "pub/../secret/a"):
        with pytest.raises(ActionDenied):
            tool(bad)


def test_authorize_for_external_callers(make):
    gov = make(policy={"permissions": {"a": "allow", "b": "deny"}})
    permit = gov.authorize("a", args={"x": 1}, agent_id="ext")
    permit.complete(result="ok")
    with pytest.raises(ConsentStateError):
        permit.complete(result="again")
    with pytest.raises(ActionDenied):
        gov.authorize("b", agent_id="ext")
    with pytest.raises(ConsentRequired) as e:
        gov.authorize("c", agent_id="ext")
    _, _, token = gov.resolve_consent(e.value.request_id, True, principal=ADMIN)
    gov.authorize("c", agent_id="ext", approval_token=token).complete(error="failed there")
    assert "ACTION_FAILED" in types(gov, gov.storage.list_executions(limit=1)[0]["id"])


def test_generic_middleware_entry(make):
    gov = make(policy={"permissions": {"db.query": "allow"}})
    assert gov.execute(ToolSpec(tool="db", action="db.query"), lambda q: q.upper(), ("x",)) == "X"
    assert PolicyRule(effect="ALLOW").effect == "allow"
