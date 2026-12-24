"""Child-process side of ProcessPlugin. End your plugin file with `serve(MyPlugin())`."""
from __future__ import annotations

import json
import sys
from typing import Any

from .plugins import HOOKS, PluginManifest, implemented_hooks


def serve(plugin: Any) -> None:
    out, sys.stdout = sys.stdout, sys.stderr  # stray prints must not corrupt the protocol
    for line in sys.stdin:
        message = json.loads(line)
        method, reply = message["method"], {"id": message["id"]}
        try:
            if method == "manifest":
                manifest = PluginManifest.model_validate(plugin.manifest).model_copy(update={"hooks": implemented_hooks(plugin)})
                reply["result"] = manifest.model_dump(mode="json")
            elif method == "initialize":
                if hasattr(plugin, "initialize"):
                    plugin.initialize(message["params"] or {})
                reply["result"] = None
            elif method in HOOKS:
                reply["result"] = getattr(plugin, method)(message["params"])
            else:
                reply["error"] = f"unknown method {method}"
        except Exception as exc:
            reply["error"] = f"{type(exc).__name__}: {exc}"
        out.write(json.dumps(reply) + "\n")
        out.flush()
