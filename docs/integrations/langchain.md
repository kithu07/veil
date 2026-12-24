# LangChain and LangGraph

```python
from governance_os import Governance
from governance_os_langchain import govern_tools
from langchain_core.tools import tool

@tool
def search(query: str) -> str:
    """Search the handbook."""
    return "Leave requests need two weeks' notice."

@tool
def send_email(to: str, body: str) -> str:
    """Send an email."""
    return "sent"

governance = Governance()
tools = govern_tools(governance, [search, send_email], agent_id="hr-helper", permissions={"search": "allow", "send_email": "deny"})
print(tools[0].invoke({"query": "leave"}))
print(tools[1].invoke({"to": "all@example.com", "body": "hi"}))   # a message saying it was blocked
```

Pass `tools` to any LangChain or LangGraph agent. By default a blocked call returns a message the model can read; use `on_block="raise"` to stop instead.

To get a receipt, run the graph inside an execution and finish it with the final text:

<!-- not run: depends on your graph -->
```python
with governance.execution("hr-helper", user_id="sam") as run:
    state = graph.invoke({"messages": [("user", "How do I request leave?")]})
    receipt = run.finish(state["messages"][-1].content).receipt
```

`governance_os_langchain.enable(governance)` lets `protect` and `protect_tool` recognise LangChain tools too.

**Limits.** Only the tools you pass through are governed. Tools with `response_format="content_and_artifact"` are refused. Tested with `langchain-core` 0.3.86 and LangGraph 0.6.11's `ToolNode`, using a scripted model. There are no adapters for CrewAI, AutoGen, the OpenAI Agents SDK or other frameworks; use [`protect_tool`](../guides/tools.md) with those.
