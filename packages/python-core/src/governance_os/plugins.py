"""Plugin contract, registry and process isolation.

Process isolation keeps a plugin out of the governance process's memory and limits what data it is
sent. It is not an OS sandbox: the child still runs as the same user.
"""
from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import tempfile
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from pydantic import Field, ValidationError, field_validator

from .errors import PluginError
from .models import Strict

PLUGIN_API_VERSION = "1.0"
CAPABILITIES = {
    "decide": "may make a decision stricter",
    "args.read": "receives redacted tool arguments",
    "output.read": "receives redacted tool results",
    "evidence.read": "receives captured source text",
    "evidence.write": "may add evidence, labelled with the plugin's id",
    "events.write": "may add audit events, labelled with the plugin's id",
    "verify": "may assess claims",
}
CATEGORIES = ("agent_adapter", "tool_adapter", "evidence_source", "policy", "verification", "consent_interface")
MAX_LINE = 4_000_000


class PluginManifest(Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,63}$")
    name: str
    version: str = Field(pattern=r"^\d+\.\d+\.\d+(?:[-+].+)?$")
    description: str = ""
    api_version: str = PLUGIN_API_VERSION
    category: str
    required_capabilities: List[str] = Field(default_factory=list)
    optional_capabilities: List[str] = Field(default_factory=list)
    config_schema: Dict[str, Any] = Field(default_factory=dict)
    dependencies: Dict[str, str] = Field(default_factory=dict)
    hooks: List[str] = Field(default_factory=list)

    @field_validator("category")
    @classmethod
    def _category(cls, v: str) -> str:
        if v not in CATEGORIES:
            raise ValueError(f"category must be one of {', '.join(CATEGORIES)}")
        return v

    @field_validator("required_capabilities", "optional_capabilities")
    @classmethod
    def _caps(cls, v: List[str]) -> List[str]:
        unknown = set(v) - set(CAPABILITIES)
        if unknown:
            raise ValueError(f"unknown capabilities: {', '.join(sorted(unknown))}")
        return v


HOOKS = ("before_execution", "after_execution", "collect_evidence", "verify_claims")
HOOK_CAPABILITY = {"before_execution": "decide", "after_execution": "events.write",
                   "collect_evidence": "evidence.write", "verify_claims": "verify"}


class Plugin:
    """Base class. Override the hooks you need; all data in and out is plain JSON."""

    manifest: PluginManifest

    def initialize(self, config: Dict[str, Any]) -> None: ...
    def shutdown(self) -> None: ...
    # before_execution(request) -> {"effect": "ALLOW|ASK|DENY", "reason": str} or None
    # after_execution(result) -> list of JSON objects recorded as PLUGIN_EVENT metadata
    # collect_evidence(result) -> list of {"source_type","source_id","text",...}
    # verify_claims({"claims": [...], "evidence": [...]}) -> list of {"claim_id","status","evidence_ids","explanation"}


def implemented_hooks(plugin: Any) -> List[str]:
    return [h for h in HOOKS if callable(getattr(plugin, h, None))]


def check_config(schema: Dict[str, Any], value: Any, path: str = "config") -> None:
    """The JSON Schema subset plugins may use: type, properties, required, additionalProperties, enum, items."""
    types = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}
    kind = schema.get("type")
    if kind and (not isinstance(value, types[kind]) or (kind in ("integer", "number") and isinstance(value, bool))):
        raise PluginError(f"{path} must be of type {kind}")
    if "enum" in schema and value not in schema["enum"]:
        raise PluginError(f"{path} must be one of {schema['enum']}")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                raise PluginError(f"{path}.{name} is required")
        for k, v in value.items():
            if k in props:
                check_config(props[k], v, f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                raise PluginError(f"{path}.{k} is not a known setting")
    if isinstance(value, list) and "items" in schema:
        for i, v in enumerate(value):
            check_config(schema["items"], v, f"{path}[{i}]")


def _version(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def satisfies(version: str, spec: str) -> bool:
    for part in filter(None, (s.strip() for s in spec.split(","))):
        m = re.match(r"^(>=|<=|==|>|<)?\s*([\d.]+)$", part)
        if not m:
            raise PluginError(f"unsupported version requirement {spec!r}")
        a, b = _version(version), _version(m.group(2))
        a, b = a + (0,) * (3 - len(a)), b + (0,) * (3 - len(b))
        if not {">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b}.get(m.group(1) or "==", a == b):
            return False
    return True


class ProcessPlugin:
    """Runs a plugin command in a child process, speaking JSON lines. See docs/plugins."""

    MAX_RESTARTS = 3

    def __init__(self, command: Sequence[str], *, timeout: float = 5.0, env: Optional[Dict[str, str]] = None) -> None:
        self.command, self.timeout = list(command), timeout
        # The parent environment often holds credentials, so only what is needed to start is passed.
        self._env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "LANG") if k in os.environ}
        self._env.update(env or {})
        self._proc: Optional[subprocess.Popen] = None
        self._lines: "queue.Queue[Optional[bytes]]" = queue.Queue()
        self._lock = threading.Lock()
        self._seq = 0
        self._starts = 0
        self._config: Optional[Dict[str, Any]] = None
        self._closed = False
        with self._lock:
            raw = self._call("manifest", None)
        try:
            self.manifest = PluginManifest.model_validate(raw)
        except ValidationError as exc:
            self.shutdown()
            raise PluginError(f"plugin sent an invalid manifest: {exc.errors()[0]['msg']}") from exc
        for hook in self.manifest.hooks:
            if hook in HOOKS:
                setattr(self, hook, lambda payload, _h=hook: self._locked(_h, payload))

    def _start(self) -> None:
        if self._closed:
            raise PluginError("plugin has been shut down")
        if self._starts > self.MAX_RESTARTS:
            raise PluginError("plugin crashed too many times and will not be restarted")
        self._starts += 1
        try:
            self._proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, env=self._env, cwd=tempfile.gettempdir())
        except OSError as exc:
            raise PluginError(f"plugin could not be started: {exc}") from exc
        lines: "queue.Queue[Optional[bytes]]" = queue.Queue()
        self._lines = lines

        def pump(stream: Any) -> None:
            while True:
                line = stream.readline(MAX_LINE + 1)
                if not line or len(line) > MAX_LINE:
                    lines.put(None)
                    return
                lines.put(line)
        threading.Thread(target=pump, args=(self._proc.stdout,), daemon=True).start()

    def _kill(self) -> None:
        proc, self._proc = self._proc, None
        if proc:
            proc.kill()
            proc.wait()
            for stream in (proc.stdin, proc.stdout):
                try:
                    stream.close()  # type: ignore[union-attr]
                except OSError:
                    pass

    def _call(self, method: str, params: Any) -> Any:
        if self._proc is None or self._proc.poll() is not None:
            self._kill()
            self._start()
            if self._config is not None and method != "initialize":
                self._call("initialize", self._config)
        self._seq += 1
        assert self._proc and self._proc.stdin
        try:
            self._proc.stdin.write(json.dumps({"id": self._seq, "method": method, "params": params}).encode() + b"\n")
            self._proc.stdin.flush()
            line = self._lines.get(timeout=self.timeout)
        except queue.Empty:
            self._kill()
            raise PluginError(f"plugin did not answer {method} within {self.timeout}s") from None
        except OSError as exc:
            self._kill()
            raise PluginError(f"plugin stopped during {method}") from exc
        if line is None:
            self._kill()
            raise PluginError(f"plugin stopped during {method}")
        try:
            reply = json.loads(line)
            if reply["id"] != self._seq:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            self._kill()
            raise PluginError(f"plugin sent a malformed reply to {method}") from None
        if reply.get("error"):
            raise PluginError(f"plugin reported: {str(reply['error'])[:300]}")
        return reply.get("result")

    def _locked(self, method: str, params: Any) -> Any:
        with self._lock:
            return self._call(method, params)

    def initialize(self, config: Dict[str, Any]) -> None:
        self._config = config
        self._locked("initialize", config)

    def shutdown(self) -> None:
        self._closed = True
        with self._lock:
            self._kill()


class Registered:
    def __init__(self, plugin: Any, granted: List[str], isolated: bool) -> None:
        self.plugin, self.granted, self.isolated = plugin, granted, isolated
        self.manifest = PluginManifest.model_validate(plugin.manifest)
        self.last_error: Optional[str] = None
        self.hooks = [h for h in (self.manifest.hooks if isolated else implemented_hooks(plugin))
                      if HOOK_CAPABILITY.get(h) in granted]


class PluginRegistry:
    def __init__(self, on_change: Callable[[Registered, bool], None], enabled: Callable[[str], bool]) -> None:
        self._items: Dict[str, Registered] = {}
        self._on_change, self._enabled = on_change, enabled

    def register(self, plugin: Any, *, trusted: bool, grant: Sequence[str], config: Optional[Dict[str, Any]]) -> PluginManifest:
        isolated = isinstance(plugin, ProcessPlugin)
        if not isolated and not trusted:
            raise PluginError("an in-process plugin can read everything this process can. Pass trusted=True if you "
                              "have reviewed it, or run it isolated with ProcessPlugin([...])")
        try:
            manifest = PluginManifest.model_validate(getattr(plugin, "manifest", None))
        except ValidationError as exc:
            raise PluginError(f"invalid plugin manifest: {exc.errors()[0]['msg']}") from exc
        if manifest.api_version.split(".")[0] != PLUGIN_API_VERSION.split(".")[0]:
            raise PluginError(f"plugin {manifest.id} targets plugin API {manifest.api_version}; this SDK provides {PLUGIN_API_VERSION}")
        if manifest.id in self._items:
            raise PluginError(f"plugin {manifest.id} is already registered")
        missing = set(manifest.required_capabilities) - set(grant)
        if missing:
            detail = "; ".join(f"{c} ({CAPABILITIES[c]})" for c in sorted(missing))
            raise PluginError(f"plugin {manifest.id} needs capabilities you have not granted: {detail}")
        extra = set(grant) - set(manifest.required_capabilities) - set(manifest.optional_capabilities)
        if extra:
            raise PluginError(f"plugin {manifest.id} did not request: {', '.join(sorted(extra))}")
        for dep, spec in manifest.dependencies.items():
            if dep not in self._items or not satisfies(self._items[dep].manifest.version, spec):
                raise PluginError(f"plugin {manifest.id} needs plugin {dep} {spec} to be registered first")
        config = config or {}
        check_config(manifest.config_schema, config)
        try:
            if hasattr(plugin, "initialize"):
                plugin.initialize(config)
        except PluginError:
            raise
        except Exception as exc:
            raise PluginError(f"plugin {manifest.id} failed to initialise: {type(exc).__name__}: {exc}") from exc
        item = Registered(plugin, sorted(grant), isolated)
        self._items[manifest.id] = item
        self._on_change(item, True)
        return manifest

    def with_hook(self, hook: str) -> List[Registered]:
        return [r for r in self._items.values() if hook in r.hooks and self._enabled(r.manifest.id)]

    def call(self, item: Registered, hook: str, payload: Any) -> Any:
        try:
            result = getattr(item.plugin, hook)(payload)
        except Exception as exc:
            message = exc.message if isinstance(exc, PluginError) else f"{type(exc).__name__}: {exc}"
            if item.last_error != message:
                item.last_error = message
                try:
                    self._on_change(item, True)
                except Exception:
                    pass
            raise PluginError(f"plugin {item.manifest.id} failed in {hook}: {message}") from exc
        if item.last_error:
            item.last_error = None
            self._on_change(item, True)
        return result

    def ids(self) -> List[str]:
        return list(self._items)

    def remove(self, plugin_id: str) -> None:
        item = self._items.pop(plugin_id, None)
        if item is None:
            raise PluginError(f"plugin {plugin_id} is not registered")
        try:
            item.plugin.shutdown()
        finally:
            self._on_change(item, False)

    def close(self) -> None:
        for item in self._items.values():
            try:
                item.plugin.shutdown()
            except Exception:
                pass
        self._items.clear()
