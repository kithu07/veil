import asyncio
from typing import Annotated, TypedDict

import pytest
from governance_os import Governance
from governance_os.errors import ActionDenied, ConfigurationError
from governance_os_langchain import enable, govern_tools
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode

DELETED = []


@tool
def read(path: str) -> str:
    """Read a file."""
    return "Kerala has a coastline of 590 km."


@tool
def delete(path: str) -> str:
    """Delete a file."""
    DELETED.append(path)
    return "gone"


@tool
async def fetch(url: str) -> str:
    """Fetch."""
    return "page"


@pytest.fixture
def gov():
    return Governance(mode="memory", policy={"permissions": {"read": "allow", "fetch": "allow", "delete": "deny"}})


def test_tools(gov):
    r, d, f = govern_tools(gov, [read, delete, fetch], agent_id="lc")
    assert r.name == "read" and r.args == read.args and r.description == read.description
    assert "590" in r.invoke({"path": "a"})
    assert "Blocked by governance" in d.invoke({"path": "a"}) and DELETED == []
    assert asyncio.run(f.ainvoke({"url": "u"})) == "page"
    with pytest.raises(ActionDenied):
        govern_tools(gov, [delete], on_block="raise")[0].invoke({"path": "a"})
    with pytest.raises(ConfigurationError):
        govern_tools(gov, [r])
    with pytest.raises(ConfigurationError):
        govern_tools(gov, [read], permissions={"nope": "ask"})


def test_langgraph_loop_with_receipt(gov):
    """A real LangGraph graph and ToolNode; the model is scripted so no LLM is needed."""
    class State(TypedDict):
        messages: Annotated[list, add_messages]
    tools = govern_tools(gov, [read, delete], agent_id="lg")

    def model(state):
        if len(state["messages"]) == 1:
            return {"messages": [AIMessage("", tool_calls=[{"name": "read", "args": {"path": "a"}, "id": "1"},
                                                           {"name": "delete", "args": {"path": "a"}, "id": "2"}])]}
        return {"messages": [AIMessage("Kerala has a coastline of 590 km.")]}
    graph = StateGraph(State)
    graph.add_node("model", model)
    graph.add_node("tools", ToolNode(tools))
    graph.add_edge(START, "model")
    graph.add_conditional_edges("model", lambda s: "tools" if s["messages"][-1].tool_calls else END)
    graph.add_edge("tools", "model")
    app = graph.compile()
    result = gov.protect(app, agent_id="lg", run_method="invoke").run({"messages": [("user", "go")]})
    assert DELETED == [] and {a.outcome for a in result.actions} == {"executed", "blocked"}
    assert result.receipt.claims[0].status.value == "SUPPORTED"


def test_protect_accepts_langchain_tools(gov):
    enable(gov)

    class Agent:
        tools = [read]

        def run(self):
            return self.tools[0].invoke({"path": "a"})
    assert gov.protect(Agent()).run().actions[0].action == "read"
