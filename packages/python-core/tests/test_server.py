import pytest
from fastapi.testclient import TestClient

from governance_os import Principal
from governance_os.cli import main
from governance_os.errors import ConsentRequired
from governance_os.server import create_app


@pytest.fixture
def api(make):
    gov = make()
    client = TestClient(create_app(gov), base_url="http://localhost:8787")

    def call(method, path, role="admin", **kw):
        ids = {"approver": {"user_id": kw.pop("user", "ann")}, "agent": {"agent_id": "ext"}}.get(role, {})
        headers = {"Authorization": f"Bearer {gov.keyring.issue_token(role, **ids)}"} if role else {}
        return client.request(method, path, headers={**headers, **kw.pop("headers", {})}, **kw)
    call.gov, call.client = gov, client
    return call


def make_request(gov, user):
    with gov.execution("bot", user_id=user, session_id="s"):
        with pytest.raises(ConsentRequired) as e:
            gov.protect_tool(lambda: 1, name="t")()
    return e.value.request_id


def test_authentication_and_roles(api):
    assert api("GET", "/v1/health", role=None).status_code == 200
    for path in ("/v1/overview", "/v1/requests", "/v1/receipts", "/v1/policies"):
        assert api("GET", path, role=None).status_code == 401
        assert api("GET", path, role="agent").status_code == 403
    assert api("GET", "/v1/policies", role="approver").status_code == 403
    assert api("PUT", "/v1/policies", role="approver", json={"default": "allow"}).status_code == 403
    assert api("PUT", "/v1/policies", role="agent", json={"default": "allow"}).status_code == 403
    assert api("POST", "/v1/tokens", role="approver", json={"role": "admin"}).status_code == 403


def test_users_are_isolated(api):
    anns, bobs = make_request(api.gov, "ann"), make_request(api.gov, "bob")
    assert [r["id"] for r in api("GET", "/v1/requests", role="approver").json()] == [anns]
    assert api("GET", f"/v1/requests/{bobs}", role="approver").status_code == 404
    assert api("POST", f"/v1/requests/{bobs}/resolve", role="approver", json={"approved": True}).status_code == 403
    assert api("POST", f"/v1/requests/{anns}/resolve", role="agent", json={"approved": True}).status_code == 403
    out = api("POST", f"/v1/requests/{anns}/resolve", role="approver", json={"approved": True, "scope": "session"})
    assert out.status_code == 200 and "gosa_" not in out.text
    assert api("POST", f"/v1/requests/{anns}/resolve", role="approver", json={"approved": True}).status_code == 409
    gid = out.json()["grant"]["id"]
    assert api("POST", f"/v1/grants/{gid}/revoke", role="approver", user="bob").status_code == 403
    assert api("POST", f"/v1/grants/{gid}/revoke", role="approver").json()["status"] == "revoked"
    with api.gov.execution("bot", user_id="bob") as run:
        rid = run.finish("Copper conducts heat.").receipt.receipt_id
    assert api("GET", f"/v1/receipts/{rid}", role="approver").status_code == 404
    assert api("GET", f"/v1/executions/{run.id}", role="approver").status_code == 404
    assert api("GET", f"/v1/receipts/{rid}").json()["verification"]["hash_valid"]
    assert api("GET", "/v1/overview", role="approver").json()["receipts"] == 0


def test_browser_protections(api):
    token = api.gov.keyring.issue_token("admin")
    c = api.client
    r = c.post("/v1/session", json={"token": token})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert c.get("/v1/overview").status_code == 200
    assert c.put("/v1/policies", json={"default": "allow"}).status_code == 403  # no CSRF header
    assert c.put("/v1/policies", json={"default": "allow"}, headers={"x-csrf-token": r.json()["csrf"]}).status_code == 200
    assert c.get("/v1/health", headers={"host": "evil.test"}).status_code == 421
    assert c.post("/v1/session", content=b"x" * 1_000_001).status_code == 413
    assert "access-control-allow-origin" not in c.get("/v1/health", headers={"origin": "https://evil.test"}).headers
    assert c.get("/../../etc/passwd").status_code == 404 and c.get("/%2e%2e/%2e%2e/server.py").status_code == 404
    assert c.post("/v1/session", json={"token": api.gov.keyring.issue_token("agent", agent_id="x")}).status_code == 403


def test_pages_answer_head_requests(api):
    get, head = api.client.get("/"), api.client.head("/")
    assert head.status_code == get.status_code and head.content == b""
    assert api.client.get("/approvals/").status_code == api.client.get("/approvals").status_code


def test_external_agent_flow(api):
    api("PUT", "/v1/policies", json={"id": "p", "permissions": {"a": "allow", "b": "deny", "c": "ask"}})
    assert api("PUT", "/v1/policies", json={"default": "nope"}).status_code == 422
    assert api("POST", "/v1/evaluate", role="agent", json={"action": "b"}).json()["effect"] == "DENY"
    assert api("POST", "/v1/authorize", role="agent", json={"action": "b"}).status_code == 403
    ok = api("POST", "/v1/authorize", role="agent", json={"action": "a", "args": {"x": 1}, "agent_id": "spoofed"}).json()
    assert api("POST", f"/v1/executions/{ok['execution_id']}/complete", role="agent", json={"result": "done"}).status_code == 200
    assert api("POST", f"/v1/executions/{ok['execution_id']}/complete", role="agent", json={"result": "done"}).status_code == 404
    assert api.gov.storage.list_executions(id=ok["execution_id"])[0]["agent_id"] == "ext"
    ask = api("POST", "/v1/authorize", role="agent", json={"action": "c"})
    assert ask.status_code == 202
    api("POST", f"/v1/requests/{ask.json()['request_id']}/resolve", json={"approved": True})
    assert api("POST", "/v1/authorize", role="agent", json={"action": "c"}).status_code == 200
    assert api("POST", "/v1/authorize", role="agent", json={"action": "c"}).status_code == 202


def test_admin_reads(api):
    make_request(api.gov, "ann")
    for path in ("/v1/agents", "/v1/plugins", "/v1/audit/verify", "/v1/audit/export", "/v1/risk", "/v1/events", "/v1/executions", "/v1/grants", "/v1/signing-key"):
        assert api("GET", path).status_code == 200, path


def test_cli(make, tmp_path, capsys):
    gov = make()
    rid = make_request(gov, "ann")
    base = ["--data-dir", str(tmp_path / "gov")]
    assert main(["pending", *base]) == 0 and rid in capsys.readouterr().out
    assert main(["approve", rid, *base, "--scope", "session"]) == 0
    assert main(["approve", rid, *base]) == 1
    assert main(["verify-audit", *base]) == 0
    assert main(["pending", "--data-dir", str(tmp_path / "none")]) == 2
    assert gov.list_grants()[0].granted_by == "cli" and Principal(id="cli").role == "user"
