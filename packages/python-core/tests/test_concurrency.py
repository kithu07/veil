import subprocess
import sys
import textwrap
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from governance_os import ApprovalDecision, Principal
from governance_os.errors import *  # noqa: F403

ADMIN = Principal(id="root", role="admin")


def ask(call):
    with pytest.raises(ConsentRequired) as e:
        call()
    return e.value.request_id


def outcome(fn):
    try:
        fn()
        return "ran"
    except GovernanceBlocked as exc:
        return exc.code


def test_one_approval_many_racers(make):
    """Several SDK instances share the database, as separate processes would."""
    ran, lock = [], threading.Lock()

    def effect():
        with lock:
            ran.append(1)
    tools = [make().protect_tool(effect, name="t") for _ in range(4)]
    gov = make()
    gov.resolve_consent(ask(tools[0]), True, principal=ADMIN)
    with ThreadPoolExecutor(16) as pool:
        results = list(pool.map(lambda i: outcome(tools[i % 4]), range(32)))
    assert results.count("ran") == 1 and len(ran) == 1 and set(results) == {"ran", "consent_required"}


def test_nothing_runs_after_revocation_commits(make):
    gov, other = make(user_id="u", session_id="s"), make()
    starts = []
    tool = gov.protect_tool(lambda: starts.append(time.monotonic()), name="t")
    _, grant, _ = gov.resolve_consent(ask(tool), ApprovalDecision.approve("session"), principal=ADMIN)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            outcome(tool)
    threads = [threading.Thread(target=loop) for _ in range(4)]
    [t.start() for t in threads]
    time.sleep(0.2)
    other.revoke_consent(grant.id, principal=ADMIN)
    time.sleep(0.05)  # a call that passed the gate just before may still be starting
    after = time.monotonic()
    time.sleep(0.15)
    stop.set()
    [t.join() for t in threads]
    assert starts and max(starts) < after


def test_expiry_race(make):
    gov = make(user_id="u")
    ran = []
    tool = gov.protect_tool(lambda: ran.append(time.time()), name="t")
    _, grant, _ = gov.resolve_consent(ask(tool), ApprovalDecision.approve("duration", duration_seconds=1), principal=ADMIN)
    from governance_os.canonical import parse_time
    end = parse_time(grant.expires_at).timestamp()
    while time.time() < end + 0.1:
        outcome(tool)
    assert ran and max(ran) <= end + 0.05


def test_concurrent_agents_do_not_share_context(make):
    gov = make(policy={"default": "allow"})

    class Agent:
        name = "a"

        def __init__(self):
            self.tools = {"echo": lambda who: {"path": f"doc-{who}", "content": f"Person {who} likes tea."}}

        def run(self, who):
            for _ in range(3):
                self.tools["echo"](who)
                time.sleep(0.001)
            return f"Person {who} likes tea."
    agent = gov.protect(Agent())
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda i: agent.for_user(f"u{i}").run(f"u{i}"), range(24)))
    assert len({r.execution_id for r in results}) == 24
    for i, r in enumerate(results):
        assert [e.source_id for e in r.evidence] == [f"doc-u{i}"] and {e.user_id for e in r.evidence} == {f"u{i}"}
        assert {e["user_id"] for e in gov.get_audit(r.audit_id)} == {f"u{i}"} and len(r.actions) == 3
    assert gov.verify_audit()["valid"]


def test_idempotency_race(make):
    ran = []
    tools = [make(policy={"default": "allow"}).protect_tool(lambda: ran.append(1), name="pay", idempotency_key=lambda: "k") for _ in range(4)]
    with ThreadPoolExecutor(12) as pool:
        results = list(pool.map(lambda i: outcome(tools[i % 4]), range(12)))
    assert results.count("ran") == 1 and len(ran) == 1


def test_real_processes_share_one_audit_chain(make, tmp_path):
    code = textwrap.dedent(f"""
        from governance_os import Governance
        g = Governance(data_dir={str(tmp_path / 'gov')!r}, policy={{"default": "allow"}})
        t = g.protect_tool(lambda: 1, name="t")
        for _ in range(15): t()
    """)
    procs = [subprocess.Popen([sys.executable, "-c", code]) for _ in range(4)]
    assert [p.wait(60) for p in procs] == [0] * 4
    gov = make()
    assert gov.verify_audit()["valid"]
    assert gov.storage.event_counts()["ACTION_EXECUTED"] == 60
