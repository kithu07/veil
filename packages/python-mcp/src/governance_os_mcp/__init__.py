"""A stdio proxy that puts governance between any MCP client and any MCP server.

    governance-os-mcp --name files --policy policy.json -- npx some-mcp-server

Tool calls become the action `<name>.<tool>`, resource reads `<name>.resources.read`, and prompts
`<name>.prompts.get`. Everything else, such as listing tools, is passed through. Because the server is
this process's child, the client has no other connection to it through the proxy's configuration.
"""
from __future__ import annotations

import argparse
import json
import logging
import subprocess
import sys
import threading
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from governance_os import Capture, Governance, GovernanceBlocked, SourceType, ToolSpec
from governance_os.canonical import safe_jsonable
from governance_os.errors import ConfigurationError, GovernanceError, RecordingError

GOVERNED = {"tools/call", "resources/read", "prompts/get"}
MAX_PENDING = 64


class RemoteError(Exception):
    """The server answered with a JSON-RPC error."""

    def __init__(self, error: Dict[str, Any]) -> None:
        super().__init__(str(error.get("message", "error")))
        self.error = error


class ToolReportedError(Exception):
    def __init__(self, result: Dict[str, Any]) -> None:
        super().__init__("the tool reported an error")
        self.result = result


def _no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate keys")
    return out


def capture_result(result: Any, call: Dict[str, Any]) -> List[Capture]:
    """MCP content blocks and resource contents as evidence."""
    found: List[Capture] = []
    source = call["resource"]
    if not isinstance(result, dict):
        return found
    texts = []
    for block in result.get("content") or []:
        if not isinstance(block, dict):
            continue
        embedded = block.get("resource")
        if block.get("type") == "text" and isinstance(block.get("text"), str):
            texts.append(block["text"])
        elif isinstance(embedded, dict) and isinstance(embedded.get("text"), str):
            found.append(Capture(SourceType.MCP_RESPONSE, str(embedded.get("uri", source)), embedded["text"]))
    for item in result.get("contents") or []:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            found.append(Capture(SourceType.MCP_RESPONSE, str(item.get("uri", source)), item["text"]))
    if texts:
        found.insert(0, Capture(SourceType.MCP_RESPONSE, source, "\n".join(texts)))
    elif not found and result.get("structuredContent") is not None:
        found.append(Capture(SourceType.MCP_RESPONSE, source, json.dumps(result["structuredContent"], ensure_ascii=False)))
    return found


class Proxy:
    def __init__(self, governance: Governance, name: str, command: List[str], *, agent_id: str, user_id: Optional[str] = None,
                 session_id: Optional[str] = None, timeout: float = 120.0, client_in: Optional[BinaryIO] = None,
                 client_out: Optional[BinaryIO] = None) -> None:
        self.gov, self.name, self.command, self.timeout = governance, name, command, timeout
        self.agent_id, self.user_id, self.session_id = agent_id, user_id, session_id
        self._in = client_in or sys.stdin.buffer
        self._out = client_out or sys.stdout.buffer
        self._out_lock, self._server_lock, self._lock = threading.Lock(), threading.Lock(), threading.Lock()
        self._waiting: Dict[str, "Future[Any]"] = {}
        self._slots = threading.BoundedSemaphore(MAX_PENDING)
        self._seq = 0
        self._server: Optional[subprocess.Popen] = None

    # -- transport
    def _to_client(self, message: Dict[str, Any]) -> None:
        with self._out_lock:
            self._out.write(json.dumps(message, ensure_ascii=False).encode() + b"\n")
            self._out.flush()

    def _to_server(self, message: Dict[str, Any]) -> None:
        assert self._server and self._server.stdin
        # Re-encoded, never relayed raw, so the server parses exactly what was evaluated.
        with self._server_lock:
            self._server.stdin.write(json.dumps(message, ensure_ascii=False).encode() + b"\n")
            self._server.stdin.flush()

    def _error(self, id_: Any, message: str, code: int = -32600) -> None:
        self._to_client({"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}})

    def run(self) -> int:
        self._server = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        reader = threading.Thread(target=self._read_server, daemon=True)
        reader.start()
        try:
            for line in self._in:
                if line.strip():
                    self._from_client(line)
        except (BrokenPipeError, KeyboardInterrupt):
            pass
        finally:
            self.gov.close()  # blocks anything still waiting for approval
            try:
                self._server.stdin.close()  # type: ignore[union-attr]
                self._server.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self._server.kill()
                self._server.wait()
        return self._server.returncode or 0

    def _read_server(self) -> None:
        assert self._server and self._server.stdout
        for line in self._server.stdout:
            try:
                message = json.loads(line)
            except ValueError:
                logging.getLogger("governance_os").warning("the MCP server wrote a line that is not JSON; it was dropped")
                continue
            if isinstance(message, dict) and "method" not in message:
                with self._lock:
                    future = self._waiting.pop(str(message.get("id")), None)
                if future:
                    if "error" in message:
                        future.set_exception(RemoteError(message["error"]))
                    else:
                        future.set_result(message.get("result"))
                    continue
            self._to_client(message)
        with self._lock:
            waiting, self._waiting = self._waiting, {}
        for future in waiting.values():
            future.set_exception(ConnectionError("the MCP server stopped"))

    def _from_client(self, line: bytes) -> None:
        try:
            message = json.loads(line, object_pairs_hook=_no_duplicates)
        except (ValueError, RecursionError):
            return self._error(None, "message is not valid JSON or has duplicate keys", -32700)
        if not isinstance(message, dict):  # a batch could smuggle a tool call past the check
            return self._error(None, "batched messages are not supported by the governance proxy")
        method = message.get("method")
        if method not in GOVERNED:
            return self._to_server(message)
        if "id" not in message:
            return None  # a governed call sent as a notification gets no answer and must not run
        if not self._slots.acquire(blocking=False):
            return self._error(message["id"], "too many calls are waiting for approval", -32000)
        threading.Thread(target=self._governed, args=(message,), daemon=True).start()
        return None

    # -- governance
    def _forward(self, message: Dict[str, Any], params: Dict[str, Any]) -> Any:
        with self._lock:
            self._seq += 1
            key = f"gos-{self._seq}"
            future: "Future[Any]" = Future()
            self._waiting[key] = future
        self._to_server({**message, "id": key, "params": params})
        try:
            result = future.result(self.timeout)
        except FutureTimeout:
            with self._lock:
                self._waiting.pop(key, None)
            from governance_os.errors import ToolTimeout
            raise ToolTimeout(f"the MCP server did not answer within {self.timeout}s; the call may still take effect") from None
        if isinstance(result, dict) and result.get("isError"):
            raise ToolReportedError(result)
        return result

    def _describe(self, method: str, params: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
        if method == "tools/call":
            tool, args = params.get("name"), params.get("arguments") or {}
            if not isinstance(tool, str) or not isinstance(args, dict):
                raise ValueError("tools/call needs a tool name and an arguments object")
            keys = ("uri", "url", "path", "file", "file_path", "filename", "resource", "to")
            targets = [args[k] for k in keys if isinstance(args.get(k), str)]
            # With several candidates, naming one would let a caller hide the other behind it.
            return f"{self.name}.{tool}", targets[0] if len(targets) == 1 else "unspecified", args
        if method == "resources/read":
            if not isinstance(params.get("uri"), str):
                raise ValueError("resources/read needs a uri")
            return f"{self.name}.resources.read", params["uri"], {"uri": params["uri"]}
        if not isinstance(params.get("name"), str):
            raise ValueError("prompts/get needs a name")
        return f"{self.name}.prompts.get", params["name"], dict(params.get("arguments") or {})

    def _governed(self, message: Dict[str, Any]) -> None:
        id_, method = message["id"], message["method"]
        try:
            params = message.get("params") or {}
            action, resource, args = self._describe(method, params)
            spec = ToolSpec(tool=action, action=action, resource=lambda **_: resource, evidence=capture_result,
                            source_type=SourceType.MCP_RESPONSE)
            # The governed function reads its own parameters, so what runs is what was approved.
            sent = json.loads(json.dumps(safe_jsonable(params)))

            def call(**_: Any) -> Any:
                return self._forward(message, sent)
            with self.gov.execution(self.agent_id, user_id=self.user_id, session_id=self.session_id):
                result = self.gov.execute(spec, call, (), args)
            self._to_client({"jsonrpc": "2.0", "id": id_, "result": result})
        except ToolReportedError as exc:
            self._to_client({"jsonrpc": "2.0", "id": id_, "result": exc.result})
        except RemoteError as exc:
            self._to_client({"jsonrpc": "2.0", "id": id_, "error": exc.error})
        except GovernanceBlocked as exc:
            text = f"Blocked by governance, and the operation did not run. {exc.message}"
            if method == "tools/call":
                self._to_client({"jsonrpc": "2.0", "id": id_, "result": {"content": [{"type": "text", "text": text}], "isError": True}})
            else:
                self._error(id_, text, -32000)
        except RecordingError as exc:
            self._error(id_, exc.message, -32001)
        except ValueError as exc:
            self._error(id_, str(exc), -32602)
        except Exception as exc:
            self._error(id_, exc.message if isinstance(exc, GovernanceError) else f"the call failed ({type(exc).__name__})", -32603)
        finally:
            self._slots.release()


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command: List[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, command = argv[:cut], argv[cut + 1:]
    p = argparse.ArgumentParser(prog="governance-os-mcp", usage="%(prog)s --name NAME [options] -- command [args...]")
    p.add_argument("--name", required=True, help="prefix for this server's actions")
    p.add_argument("--policy", help="JSON policy file (one policy or a list)")
    p.add_argument("--data-dir", default=".governance")
    p.add_argument("--modules", default="consent,proof")
    p.add_argument("--agent", default="mcp-client")
    p.add_argument("--user")
    p.add_argument("--session")
    p.add_argument("--timeout", type=float, default=120)
    p.add_argument("--approval-timeout", type=float, default=300)
    args = p.parse_args(argv)
    if not command:
        p.error("give the MCP server command after --")
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    try:
        policy = json.loads(Path(args.policy).read_text("utf-8")) if args.policy else None
        gov = Governance(args.modules.split(","), data_dir=args.data_dir, policy=policy, approval_timeout=args.approval_timeout)
    except (GovernanceError, ConfigurationError, OSError, ValueError) as exc:
        print(f"governance-os-mcp: {exc}", file=sys.stderr)
        return 2
    return Proxy(gov, args.name, command, agent_id=args.agent, user_id=args.user, session_id=args.session, timeout=args.timeout).run()

