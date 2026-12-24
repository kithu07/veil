"""Wrappers for agents and tools. None of them modify the object they are given."""
from __future__ import annotations

import copy
import inspect
import types
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .canonical import safe_jsonable
from .errors import ConfigurationError
from .models import Coverage, Policy
from .policy import parse_policy
from .runtime import ExecutionContext, Governance, ToolSpec, _current

SINGLE = ("run", "arun", "invoke", "ainvoke", "call", "execute", "__call__")
RUN_METHODS = ("run", "invoke", "arun", "ainvoke", "kickoff", "chat", "__call__")
SPEC_FIELDS = ("action", "resource", "resource_version", "purpose", "consequence", "reversible", "data_shared",
               "evidence", "source_type", "timeout", "idempotency_key", "context")


def tool_spec(**spec: Any) -> Callable[[Any], Any]:
    """Describe a tool for governance without depending on a Governance instance.

        @tool_spec(action="files.read", resource="file:{path}")
        def read_file(path): ...
    """
    _check_fields(spec)

    def mark(fn: Any) -> Any:
        fn.__governance__ = spec
        return fn
    return mark


def _check_fields(options: Dict[str, Any]) -> None:
    unknown = set(options) - set(SPEC_FIELDS)
    if unknown:
        raise ConfigurationError(f"unknown tool options: {', '.join(sorted(unknown))}")


def _is_function(tool: Any) -> bool:
    return inspect.isroutine(tool)


def _is_async(fn: Any) -> bool:
    return inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(getattr(fn, "__call__", None))


def _governed(gov: Governance, spec: ToolSpec, fn: Callable[..., Any], agent_id: Optional[str], require: bool,
              swap: Optional[Tuple[Any, Any]] = None) -> Callable[..., Any]:
    def out(result: Any) -> Any:  # a chaining method must not hand back the unprotected object
        return swap[1] if swap and result is swap[0] else result
    if _is_async(fn):
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            return out(await gov.execute_async(spec, fn, args, kwargs, agent_id=agent_id, require_context=require))
    else:
        def wrapper(*args: Any, **kwargs: Any) -> Any:  # type: ignore[misc]
            return out(gov.execute(spec, fn, args, kwargs, agent_id=agent_id, require_context=require))
    # functools.wraps would add __wrapped__, a handle on the unprotected function.
    wrapper.__name__ = getattr(fn, "__name__", spec.tool)
    wrapper.__doc__ = getattr(fn, "__doc__", None)
    try:
        wrapper.__signature__ = inspect.signature(fn)  # type: ignore[attr-defined]
        wrapper.__annotations__ = dict(getattr(fn, "__annotations__", {}))
    except (TypeError, ValueError):
        pass
    wrapper.__governed__ = spec.action  # type: ignore[attr-defined]
    return wrapper


class ProtectedTool:
    """Proxy for a tool object. Every public method is governed; private attributes are not reachable by name."""

    def __init__(self, gov: Governance, tool: Any, name: str, specs: Dict[str, ToolSpec], default: Callable[[str], ToolSpec],
                 agent_id: Optional[str], require: bool) -> None:
        def resolve(attr: str) -> Any:
            if attr.startswith("_") and attr != "__call__":
                raise AttributeError(f"{attr} is not available through a protected tool")
            value = getattr(tool, attr)
            if not callable(value):
                return value
            if attr not in specs:
                specs[attr] = default(attr)
            return _governed(gov, specs[attr], value, agent_id, require, (tool, self))
        object.__setattr__(self, "_resolve", resolve)
        object.__setattr__(self, "__governed__", name)

    def __getattr__(self, attr: str) -> Any:
        return object.__getattribute__(self, "_resolve")(attr)

    def __setattr__(self, attr: str, value: Any) -> None:
        raise AttributeError("a protected tool cannot be modified")

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return object.__getattribute__(self, "_resolve")("__call__")(*args, **kwargs)


def _tool_name(tool: Any, given: Optional[str]) -> str:
    if given:
        return given
    name = getattr(tool, "name", None) or getattr(tool, "__name__", None)
    return name if isinstance(name, str) else type(tool).__name__


def protect_tool(gov: Governance, tool: Any, *, name: Optional[str] = None,
                 permissions: Union[None, str, Dict[str, Any]] = None, agent_id: Optional[str] = None,
                 methods: Optional[Dict[str, Dict[str, Any]]] = None, _require_context: bool = False,
                 **options: Any) -> Any:
    """Wrap a function or a tool object.

    `permissions` maps operations to allow/ask/deny: {"send": "ask"} for an object, or just "ask" for a function.
    `methods` gives per-method options. Other options (action, resource, ...) apply to a single-operation tool.
    """
    if getattr(tool, "__governed__", None):
        raise ConfigurationError(f"{_tool_name(tool, name)} is already protected")
    for matches, wrap in gov._adapters:
        if matches(tool):
            return wrap(gov, tool, name=name, permissions=permissions, agent_id=agent_id, _require_context=_require_context, **options)
    if not callable(tool) and _is_plain(tool):
        raise ConfigurationError(f"{type(tool).__name__} is not a tool")
    tool_name = _tool_name(tool, name)
    marked = getattr(tool, "__governance__", {})
    _check_fields(options)

    if _is_function(tool):
        merged = {**marked, **options}
        action = merged.pop("action", None) or tool_name
        spec = ToolSpec(tool=tool_name, action=action, policy=_tool_policy(tool_name, permissions, lambda op: action), **merged)
        return _governed(gov, spec, tool, agent_id, _require_context)

    if isinstance(permissions, str):
        permissions = {"*": permissions}
    if permissions:
        absent = [op for op in permissions if "*" not in op and not callable(getattr(tool, op, None))]
        if absent:
            raise ConfigurationError(f"{tool_name} has no operation named {', '.join(absent)}")
    base = options.pop("action", None) or tool_name

    def action_for(op: str) -> str:
        return base if op in SINGLE else f"{base}.{op}"
    policy = _tool_policy(tool_name, permissions, action_for)

    def default(op: str) -> ToolSpec:
        own = {**options, **getattr(getattr(tool, op), "__governance__", {}), **(methods or {}).get(op, {})}
        _check_fields(own)
        return ToolSpec(tool=tool_name, action=own.pop("action", None) or action_for(op), policy=policy, **own)
    return ProtectedTool(gov, tool, tool_name, {}, default, agent_id, _require_context)


def _is_plain(tool: Any) -> bool:
    return tool is None or isinstance(tool, (str, bytes, int, float, dict, list, tuple, set))


def _tool_policy(name: str, permissions: Union[None, str, Dict[str, Any]], action_for: Callable[[str], str]) -> Optional[Policy]:
    if not permissions:
        return None
    if isinstance(permissions, str):
        permissions = {"*": permissions}
    return parse_policy({"id": f"tool:{name}", "level": "tool",
                         "permissions": {("*" if op == "*" else action_for(op)): v for op, v in permissions.items()}})


class ProtectedAgent:
    """Runs the agent with governed tools and returns a GovernedResult from its run methods."""

    def __init__(self, gov: Governance, agent: Any, agent_id: str, run_method: Optional[str], coverage: Coverage,
                 user_id: Optional[str], session_id: Optional[str], purpose: Optional[str]) -> None:
        self._gov, self._agent, self.agent_id, self._run_method, self.coverage = gov, agent, agent_id, run_method, coverage
        self._user_id, self._session_id, self._purpose = user_id, session_id, purpose

    def for_user(self, user_id: Optional[str] = None, session_id: Optional[str] = None, purpose: Optional[str] = None) -> "ProtectedAgent":
        """The same protected agent acting for a particular user or session."""
        return ProtectedAgent(self._gov, self._agent, self.agent_id, self._run_method, self.coverage,
                              user_id or self._user_id, session_id or self._session_id, purpose or self._purpose)

    def _context(self) -> ExecutionContext:
        return ExecutionContext(self.agent_id, self._user_id or self._gov.user_id, self._session_id or self._gov.session_id, self._purpose)

    def _govern(self, method: Callable[..., Any], args: tuple, kwargs: dict) -> Any:
        gov, ctx = self._gov, self._context()
        gov._ensure_started(ctx)

        def finish(output: Any) -> Any:
            if inspect.isgenerator(output) or inspect.isasyncgen(output):
                ctx.warn("The agent returned a stream. Tools it calls while streaming run outside this execution.")
            return gov._finish_run(ctx, output, self.coverage)

        async def finish_async(awaitable: Any) -> Any:
            reset = _current.set(ctx)
            try:
                output = await awaitable
            except BaseException as exc:
                gov._fail_execution(ctx, exc)
                raise
            finally:
                _current.reset(reset)
            return finish(output)
        reset = _current.set(ctx)
        try:
            output = method(*args, **kwargs)
        except BaseException as exc:
            gov._fail_execution(ctx, exc)
            raise
        finally:
            _current.reset(reset)
        return finish_async(output) if inspect.isawaitable(output) else finish(output)

    def run(self, *args: Any, **kwargs: Any) -> Any:
        """Run the agent. Returns a GovernedResult, or an awaitable of one if the agent is async."""
        method = self._agent if self._run_method is None else getattr(self._agent, self._run_method)
        return self._govern(method, args, kwargs)

    __call__ = run

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        value = getattr(self._agent, name)
        if not callable(value) or getattr(value, "__governed__", None):
            return value
        if name in RUN_METHODS:
            return lambda *a, **k: self._govern(value, a, k)

        def in_context(*args: Any, **kwargs: Any) -> Any:
            """Other methods keep their own return value; tools they call are governed."""
            reset = _current.set(self._context())
            try:
                result = value(*args, **kwargs)
            finally:
                _current.reset(reset)
            if not inspect.isawaitable(result):
                return result

            async def awaiting() -> Any:
                inner = _current.set(self._context())
                try:
                    return await result
                finally:
                    _current.reset(inner)
            return awaiting()
        return in_context


def protect(gov: Governance, agent: Any, *, agent_id: Optional[str] = None, name: Optional[str] = None,
            tools: Optional[str] = None, permissions: Optional[Dict[str, Any]] = None,
            tool_options: Optional[Dict[str, Dict[str, Any]]] = None, run_method: Optional[str] = None,
            user_id: Optional[str] = None, session_id: Optional[str] = None, purpose: Optional[str] = None) -> ProtectedAgent:
    """Wrap an existing agent.

    Tools are found in the agent's `tools` attribute (a dict or list; use `tools="other_name"` if it differs).
    A shallow copy of the agent gets governed replacements; the original is left alone. Anything the agent
    reaches in another way is outside the boundary and is listed in `.coverage`.
    """
    if isinstance(agent, ProtectedAgent):
        raise ConfigurationError("this agent is already protected")
    label = name or getattr(agent, "name", None)
    agent_id = agent_id or (label if isinstance(label, str) else None) or getattr(agent, "__name__", None) or type(agent).__name__
    coverage = Coverage()
    attribute = tools or "tools"
    tool_options = dict(tool_options or {})
    found = None if _is_function(agent) else getattr(agent, attribute, None)
    if tools and found is None:
        raise ConfigurationError(f"the agent has no attribute {tools!r}")
    target = agent
    agent_policy = parse_policy({"id": f"agent-code:{agent_id}", "level": "tool", "permissions": permissions}) if permissions else None

    def wrap(tool: Any, given: Optional[str]) -> Any:
        tool_name = _tool_name(tool, given)
        if getattr(tool, "__governed__", None):
            coverage.protected.append(f"{tool_name} (already protected)")
            return tool
        if not callable(tool) and _is_plain(tool):
            coverage.unprotected.append(f"{tool_name}: not a callable tool")
            return tool
        if inspect.ismethod(tool) and tool.__self__ is agent:
            # Otherwise the tool's `self.tools` would still be the original, unprotected set.
            tool = types.MethodType(tool.__func__, target)
        opts = dict(tool_options.pop(tool_name, {}))
        if agent_policy is not None and "permissions" in opts:
            raise ConfigurationError(f"give permissions for {tool_name} once, either on the agent or on the tool")
        governed = protect_tool(gov, tool, name=given, agent_id=agent_id, _require_context=True, **opts)
        coverage.protected.append(tool_name)
        return governed

    if found:
        try:
            target = copy.copy(agent)
        except Exception as exc:
            raise ConfigurationError(f"this agent cannot be copied ({exc}). Protect its tools with protect_tool and "
                                     "build the agent with them") from exc
        if isinstance(found, dict):
            replacement: Any = {k: wrap(v, k if isinstance(k, str) else None) for k, v in found.items()}
        elif isinstance(found, (list, tuple)):
            replacement = type(found)(wrap(t, None) for t in found)
        else:
            raise ConfigurationError(f"agent.{attribute} must be a dict or list of tools; protect them individually with protect_tool")
        try:
            setattr(target, attribute, replacement)
        except Exception as exc:
            raise ConfigurationError(f"this agent cannot be wrapped ({exc}). Protect its tools with protect_tool and "
                                     "build the agent with them") from exc
        if getattr(agent, attribute) is getattr(target, attribute):
            raise ConfigurationError(f"replacing agent.{attribute} had no effect, so its tools cannot be governed this way")
    else:
        coverage.notes.append("No tools were found, so no tool calls are governed. Only the final output is examined.")
        gov_log(agent_id)
    if tool_options:
        raise ConfigurationError(f"tool_options names tools the agent does not have: {', '.join(tool_options)}")
    if agent_policy is not None:
        gov.policy.add_code_policy(agent_policy.model_copy(update={"agent": agent_id}))
    if not _is_function(agent):
        for attr, value in list(getattr(agent, "__dict__", {}).items()):
            if attr == attribute or attr.startswith("__"):
                continue
            if _is_function(value) or (not _is_plain(value) and getattr(value, "tools", None)):
                coverage.unprotected.append(f"agent.{attr}: callable directly, bypassing governance")
    coverage.notes.append("Network calls, closures and objects the agent uses without its tool list are not visible here.")
    method = run_method or (None if _is_function(agent) else next((m for m in RUN_METHODS if callable(getattr(target, m, None))), None))
    if method is None and not callable(target):
        raise ConfigurationError("no run method found; pass run_method='...'")
    if not _is_function(agent) and method == "__call__":
        method = None
    gov._agent_names[agent_id] = label if isinstance(label, str) else agent_id
    gov.storage.put_doc("agents", agent_id, {
        "id": agent_id, "name": gov._agent_names[agent_id], "type": f"{type(agent).__module__}.{type(agent).__qualname__}",
        "sdk": "python", "modules": gov.modules, "coverage": coverage.model_dump(),
        "code_policies": safe_jsonable([p.model_dump(mode="json", exclude_none=True) for p in gov.policy.code_policies])})
    return ProtectedAgent(gov, target, agent_id, method, coverage, user_id, session_id, purpose)


def gov_log(agent_id: str) -> None:
    from .runtime import log
    log.warning("%s has no discoverable tools; its tool calls, if any, are NOT governed", agent_id)


__all__: List[str] = ["protect", "protect_tool", "tool_spec", "ProtectedAgent", "ProtectedTool"]
