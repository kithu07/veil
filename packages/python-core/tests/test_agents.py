import asyncio

import pytest
from conftest import types

from governance_os.errors import *  # noqa: F403


class Research:
    """An ordinary agent that knows nothing about governance."""

    def __init__(self):
        self.tools = {"read": lambda path: {"path": path, "content": "Kerala has a coastline of 590 km."}, "wipe": self.wipe}
        self.wiped = False
        self.helper = len

    def wipe(self):
        self.wiped = True

    def run(self, task):
        self.tools["read"]("a.md")
        if task == "wipe":
            self.tools["wipe"]()
        return "Kerala has a coastline of 590 km."


POLICY = {"default": "deny", "permissions": {"read": "allow"}}


@pytest.mark.parametrize("modules", [["consent"], ["proof"], ["consent", "proof"]])
def test_module_independence(make, modules):
    gov, agent = make(modules, policy=POLICY), Research()
    original = dict(agent.tools)
    protected = gov.protect(agent)
    r = protected.run("x")
    assert r.output.startswith("Kerala") and agent.tools == original
    assert bool(r.receipt) == ("proof" in modules) and bool(r.evidence) == ("proof" in modules)
    assert ("POLICY_EVALUATED" in types(gov, r.audit_id)) == ("consent" in modules)
    if "consent" in modules:
        with pytest.raises(ActionDenied):
            protected.run("wipe")
        assert not agent.wiped
    else:
        protected.run("wipe")
        assert gov.storage.list_events(types=["ACTION_EXECUTED"])[-1]["decision"] is None
    with pytest.raises(ConfigurationError):
        gov.verify_claims(["x"]) if "proof" not in modules else make(["proof"]).evaluate("x")


def test_coverage_is_honest(make, caplog):
    gov = make()
    cov = gov.protect(Research()).coverage
    assert cov.protected == ["read", "wipe"] and any("helper" in x for x in cov.unprotected) and cov.notes
    plain = gov.protect(lambda q: "Copper conducts electricity.", agent_id="fn")
    assert any("no tool calls are governed" in n for n in plain.coverage.notes) and "NOT governed" in caplog.text
    assert plain.run("x").receipt.claims


def test_async_agent_and_list_tools(make):
    async def add(a, b):
        return a + b

    class Agent:
        name = "calc"

        def __init__(self):
            self.tools = [add]

        async def run(self, a, b):
            return await self.tools[0](a, b)
    gov = make(policy={"permissions": {"add": "allow"}})
    r = asyncio.run(gov.protect(Agent()).run(2, 3))
    assert r.output == 5 and r.actions[0].outcome == "executed"


def test_agent_errors_propagate(make):
    class Agent:
        tools = {"boom": lambda: 1 / 0}

        def run(self):
            return self.tools["boom"]()
    gov = make(policy={"default": "allow"})
    with pytest.raises(ZeroDivisionError):
        gov.protect(Agent()).run()
    seen = types(gov, gov.storage.list_executions()[0]["id"])
    assert "ACTION_FAILED" in seen and "AGENT_FAILED" in seen


def test_agent_level_permissions_and_options(make):
    gov = make(user_id="u")
    agent = gov.protect(Research(), agent_id="r", permissions={"files.read": "allow", "wipe": "deny"},
                        tool_options={"read": {"action": "files.read", "resource": "{path}"}})
    assert agent.run("x").actions[0].resource == "a.md"
    with pytest.raises(ActionDenied):
        agent.run("wipe")
    with pytest.raises(ConfigurationError):
        gov.protect(Research(), tool_options={"reed": {}})
    with pytest.raises(ConfigurationError):
        gov.protect(agent)


def test_unwrappable_agent_is_refused(make):
    class Fixed:
        __slots__ = ()
        tools = {"t": lambda: 1}

        def run(self):
            return 1

    class Computed:
        @property
        def tools(self):
            return {"t": lambda: 1}

        def run(self):
            return 1
    for agent in (Fixed(), Computed()):
        with pytest.raises(ConfigurationError):
            make().protect(agent)
    with pytest.raises(ConfigurationError):
        make().protect(object())


def test_other_methods_stay_governed(make):
    class Agent(Research):
        def step(self):
            self.tools["wipe"]()
    a = Agent()
    with pytest.raises(ActionDenied):
        make(policy=POLICY).protect(a).step()
    assert not a.wiped
