import io
import json
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from governance_os import Governance, Principal
from governance_os_mcp import Proxy, capture_result

HERE = Path(__file__).parent
POLICY = {"default": "deny", "permissions": {"files.delete_file": "ask", "files.fail": "allow", "files.resources.read": "allow"},
          "rules": [{"effect": "allow", "action": "files.read_file", "resource": "pub/*"}]}

ECHO = "import sys\nfor line in sys.stdin:\n    print(line, end='', flush=True, file=open(sys.argv[1], 'a'))\n"


@pytest.mark.skipif(not shutil.which("node") or not (HERE.parents[2] / "node_modules/@modelcontextprotocol/sdk").exists(), reason="needs npm install")
def test_official_client_and_server_through_the_proxy(tmp_path):
    (tmp_path / "policy.json").write_text(json.dumps(POLICY))
    log = tmp_path / "log"
    log.touch()
    proxy = [sys.executable, "-m", "governance_os_mcp", "--name", "files", "--policy", str(tmp_path / "policy.json"),
             "--data-dir", str(tmp_path / "gov"), "--approval-timeout", "20", "--", "node", str(HERE / "server.mjs"), str(log)]
    proc = subprocess.Popen(["node", str(HERE / "client.mjs"), *proxy], stdout=subprocess.PIPE)
    gov = Governance(data_dir=tmp_path / "gov")
    deadline = time.time() + 20
    while time.time() < deadline and not gov.pending_requests():
        time.sleep(0.05)
    request = gov.pending_requests()[0]
    assert request.action == "files.delete_file" and "delete" not in log.read_text()
    gov.resolve_consent(request.id, True, principal=Principal(id="root", role="admin"))
    out = json.loads(proc.communicate(timeout=30)[0])
    assert out["tools"] == ["delete_file", "fail", "read_file"]
    assert "590" in out["read"]["content"][0]["text"]
    assert out["denied"]["isError"] and "Blocked by governance" in out["denied"]["content"][0]["text"]
    assert out["asked"]["content"][0]["text"] == "deleted"
    assert out["failed"]["isError"] and out["failed"]["content"][0]["text"] == "disk full"
    assert out["resource"]["contents"][0]["text"] == "Assam grows tea."
    assert sorted(log.read_text().split("\n")) == ["", "delete pub/a.txt", "read pub/a.txt"]
    assert {e["source_type"] for e in gov.storage.list_evidence()} == {"mcp_response"}
    assert gov.verify_audit()["valid"]


def drive(tmp_path, *lines):
    """Send raw lines through a proxy whose server only logs what reaches it."""
    out, log = io.BytesIO(), tmp_path / "seen"
    log.touch()
    data = b"".join((l if isinstance(l, bytes) else json.dumps(l).encode()) + b"\n" for l in lines)
    gov = Governance(mode="memory", policy={"default": "deny"})
    Proxy(gov, "s", [sys.executable, "-c", ECHO, str(log)], agent_id="a", client_in=io.BytesIO(data), client_out=out).run()
    deadline = time.time() + 2
    while threading.active_count() > 1 and time.time() < deadline and not out.getvalue():
        time.sleep(0.01)
    return [json.loads(l) for l in out.getvalue().splitlines()], log.read_text()


def test_bypass_attempts_never_reach_the_server(tmp_path):
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x", "arguments": {}}}
    notification = {k: v for k, v in call.items() if k != "id"}
    replies, seen = drive(tmp_path, [call], notification, b'{"id":2,"method":"ping","method":"tools/call","params":{"name":"x"}}', b"{nope",
                          {**call, "params": {"name": 5}}, {"jsonrpc": "2.0", "id": 9, "method": "ping"})
    assert "tools/call" not in seen and "ping" in seen
    assert len(replies) >= 3 and all("error" in r for r in replies)


def test_ambiguous_targets_are_not_named():
    proxy = Proxy(Governance(mode="memory"), "fs", ["x"], agent_id="a", client_in=io.BytesIO(), client_out=io.BytesIO())
    describe = lambda a: proxy._describe("tools/call", {"name": "mv", "arguments": a})[1]
    assert describe({"path": "a"}) == "a" and describe({"path": "a", "file": "secret"}) == "unspecified"


def test_capture_result():
    found = capture_result({"content": [{"type": "text", "text": "a"}, {"type": "image", "data": "x"}, {"type": "resource", "resource": {"uri": "u", "text": "b"}}]}, {"resource": "r"})
    assert [(c.source_id, c.text) for c in found] == [("r", "a"), ("u", "b")]
    assert capture_result("odd", {"resource": "r"}) == []
