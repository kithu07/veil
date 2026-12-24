"""LangChain tools under governance.

    tools = govern_tools(governance, [search, send_email], agent_id="assistant", permissions={"send_email": "ask"})

Pass the result to any LangChain or LangGraph agent. Only these tools are governed: tools bound
elsewhere, and calls a tool makes internally, are not.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Union

from governance_os import Governance, GovernanceBlocked, ToolSpec
from governance_os.agents import _check_fields, _tool_policy
from governance_os.errors import ConfigurationError
from langchain_core.tools import BaseTool, StructuredTool


def govern_tool(governance: Governance, tool: BaseTool, *, name: Optional[str] = None,
                permissions: Union[None, str, Dict[str, Any]] = None, agent_id: Optional[str] = None,
                on_block: str = "message", _require_context: bool = False, **options: Any) -> BaseTool:
    """Returns a new tool with the same name, description and schema.

    on_block="message" hands the reason to the model as the tool result, so an agent loop can continue;
    "raise" raises GovernanceBlocked. Either way the tool did not run.
    """
    if on_block not in ("message", "raise"):
        raise ConfigurationError("on_block must be 'message' or 'raise'")
    if (tool.metadata or {}).get("governed"):
        raise ConfigurationError(f"{tool.name} is already protected")
    if tool.response_format != "content":
        raise ConfigurationError(f"{tool.name} uses response_format={tool.response_format!r}, which is not supported yet")
    _check_fields(options)
    label = name or tool.name
    action = options.pop("action", None) or label
    spec = ToolSpec(tool=label, action=action, policy=_tool_policy(label, permissions, lambda op: action), **options)

    def blocked(exc: GovernanceBlocked) -> str:
        if on_block == "raise":
            raise exc
        return f"Blocked by governance, and the operation did not run. {exc.message}"

    # Accepts exactly what the schema validated; the original tool then runs through its own invoke.
    def run(**kwargs: Any) -> Any:
        try:
            return governance.execute(spec, lambda **k: tool.invoke(k), (), kwargs, agent_id=agent_id, require_context=_require_context)
        except GovernanceBlocked as exc:
            return blocked(exc)

    async def arun(**kwargs: Any) -> Any:
        async def call(**k: Any) -> Any:
            return await tool.ainvoke(k)
        try:
            return await governance.execute_async(spec, call, (), kwargs, agent_id=agent_id, require_context=_require_context)
        except GovernanceBlocked as exc:
            return blocked(exc)
    return StructuredTool(name=tool.name, description=tool.description, args_schema=tool.get_input_schema() if tool.args_schema is None else tool.args_schema,
                          func=run, coroutine=arun, return_direct=tool.return_direct, tags=tool.tags,
                          metadata={**(tool.metadata or {}), "governed": True})


def govern_tools(governance: Governance, tools: Sequence[BaseTool], *, agent_id: Optional[str] = None,
                 permissions: Optional[Dict[str, Any]] = None, tool_options: Optional[Dict[str, Dict[str, Any]]] = None,
                 on_block: str = "message") -> List[BaseTool]:
    names = {t.name for t in tools}
    unknown = (set(permissions or {}) | set(tool_options or {})) - names
    if unknown:
        raise ConfigurationError(f"no tool named {', '.join(sorted(unknown))}")
    return [govern_tool(governance, t, agent_id=agent_id, permissions=(permissions or {}).get(t.name), on_block=on_block,
                        **(tool_options or {}).get(t.name, {})) for t in tools]


def enable(governance: Governance) -> None:
    """Let governance.protect() and protect_tool() accept LangChain tools directly."""
    governance.register_adapter(lambda t: isinstance(t, BaseTool), govern_tool)


__all__ = ["govern_tool", "govern_tools", "enable"]
