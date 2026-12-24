"""The orchestrator. Every wrapper, adapter and middleware goes through `Governance.execute`."""
from __future__ import annotations

import asyncio
import contextvars
import inspect
import json
import logging
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from .canonical import (DEFAULTS, canonical_json, new_id, normalize_resource, now_iso, safe_jsonable, sha256_hex,
                        snapshot)
from .consent import ConsentEngine
from .errors import (ActionDenied, ApprovalInvalid, AuthorizationError, ConfigurationError, ConsentDenied,
                     ConsentExpired, ConsentRequired, ConsentStateError, ContextLost, DuplicateExecution, GovernanceBlocked,
                     GovernanceError, GovernanceUnavailable, NotFoundError, PolicyIndeterminate, RecordingError,
                     StorageError, ToolTimeout)
from .models import (ActionRecord, ApprovalDecision, ApprovalRequest, Claim, ClaimStatus, ConsentGrant, Coverage,
                     Decision, Effect, EventType, EvidenceItem, EvidenceReceipt, GovernanceEvent, GovernanceRequest,
                     GovernedResult, GrantKind, Policy, Principal, RequestStatus, SourceType, stricter)
from .plugins import PluginManifest, PluginRegistry, Registered
from .policy import PolicyEngine, RiskEngine, parse_policy
from .proof.citations import check_citations, fetch
from .proof.evidence import (Capture, EvidenceConfig, EvidenceMapper, LiveEvidence, MAX_ITEMS, default_mapper,
                             echoes_input, to_live)
from .proof.extraction import ClaimExtractor, HeuristicExtractor, find_urls
from .proof.receipts import seal, summarise
from .proof.verification import ClaimVerifier, LexicalVerifier
from .redaction import Redactor
from .security import Keyring
from .storage import SQLiteStorage, Storage

log = logging.getLogger("governance_os")
ApprovalHandler = Callable[[ApprovalRequest], Any]


@dataclass
class ExecutionContext:
    """One agent run (or one standalone tool call) and what was observed during it."""
    agent_id: str
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    purpose: Optional[str] = None
    execution_id: str = field(default_factory=lambda: new_id("exec"))
    trace_id: str = field(default_factory=lambda: new_id("trace"))
    started_at: str = field(default_factory=now_iso)
    evidence: List[LiveEvidence] = field(default_factory=list)
    actions: List[ActionRecord] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)
    started: bool = False
    root_event: Optional[str] = None
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)

    def warn(self, message: str) -> None:
        with self.lock:
            if message not in self.warnings:
                self.warnings.append(message)


_current: "contextvars.ContextVar[Optional[ExecutionContext]]" = contextvars.ContextVar("governance_context", default=None)


def current_execution() -> Optional[ExecutionContext]:
    return _current.get()


def propagate(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Carry the current execution into a thread: `pool.submit(propagate(fn), ...)`."""
    ctx = contextvars.copy_context()
    return lambda *a, **k: ctx.copy().run(fn, *a, **k)


@dataclass
class ToolSpec:
    """How one tool operation maps onto governance."""
    tool: str
    action: str
    resource: Union[None, str, Callable[..., str]] = None
    resource_version: Optional[Callable[..., Any]] = None
    purpose: Optional[str] = None
    consequence: Optional[str] = None
    reversible: Optional[bool] = None
    data_shared: Optional[List[str]] = None
    evidence: Union[bool, EvidenceMapper] = True
    source_type: Optional[SourceType] = None
    timeout: Optional[float] = None
    idempotency_key: Optional[Callable[..., Optional[str]]] = None
    context: Optional[Callable[..., Dict[str, Any]]] = None
    policy: Optional[Policy] = None  # tool-level rules, applied to this wrapper only


class _Call:
    """State of one governed call; the sync and async drivers share every step."""

    def __init__(self, gov: "Governance", spec: ToolSpec, fn: Callable[..., Any], args: tuple, kwargs: dict,
                 ctx: ExecutionContext, token: Optional[str]) -> None:
        self.gov, self.spec, self.fn, self.ctx, self.token = gov, spec, fn, ctx, token
        self.args, self.kwargs = snapshot(args), snapshot(kwargs)
        self.standalone = False
        self.extra: Tuple[Effect, str] = (Effect.ALLOW, "")
        self.decision: Optional[Decision] = None
        self.request_id: Optional[str] = None
        self.grant: Optional[ConsentGrant] = None
        self.key: Optional[str] = None
        self.last_event: Optional[str] = None
        try:
            bound = inspect.signature(fn).bind(*self.args, **self.kwargs)
            bound.apply_defaults()
            self.named: Dict[str, Any] = dict(bound.arguments)
            for name, p in inspect.signature(fn).parameters.items():
                if p.kind is p.VAR_KEYWORD:
                    self.named.update(self.named.pop(name, {}))
        except (TypeError, ValueError):
            self.named = {**{f"arg{i}": a for i, a in enumerate(self.args)}, **self.kwargs}
        self.problem: Optional[str] = None
        self.req = self._request()

    def _request(self) -> GovernanceRequest:
        spec, gov = self.spec, self.gov
        resource, preview, digest, version, context = "unspecified", None, "", None, {}
        try:
            plain = safe_jsonable(self.named)
            digest = gov.keyring.mac("args", canonical_json(plain))
            preview = gov.redactor.preview(plain)
            if callable(spec.resource):
                resource = str(spec.resource(*self.args, **self.kwargs))
            elif spec.resource:
                resource = spec.resource.format(**self.named)
            resource = normalize_resource(resource)
            version = self._version()
            if spec.context:
                context = spec.context(*self.args, **self.kwargs)
            if spec.idempotency_key:
                key = spec.idempotency_key(*self.args, **self.kwargs)
                if key is not None:
                    self.key = sha256_hex(canonical_json([self.ctx.agent_id, self.ctx.user_id, spec.action, key]))
        except Exception as exc:
            self.problem = f"the request could not be described safely ({type(exc).__name__})"
        purpose = spec.purpose or self.ctx.purpose
        return GovernanceRequest(
            execution_id=self.ctx.execution_id, trace_id=self.ctx.trace_id, agent_id=self.ctx.agent_id,
            user_id=self.ctx.user_id, session_id=self.ctx.session_id, tool=spec.tool, action=spec.action,
            resource=resource, args_preview=preview, args_digest=digest, resource_version=version,
            purpose=gov.redactor.text(purpose) if purpose else None,
            purpose_source="developer" if spec.purpose else "agent", consequence=spec.consequence,
            reversible=spec.reversible, data_shared=spec.data_shared, context=context)

    def _version(self) -> Optional[str]:
        if not self.spec.resource_version:
            return None
        return sha256_hex(str(self.spec.resource_version(*self.args, **self.kwargs)))

    def emit(self, type_: EventType, **kw: Any) -> GovernanceEvent:
        kw.setdefault("module", "core")
        # Resources can carry query-string secrets; matching uses the original, logs do not.
        event = self.gov._emit(type_, self.ctx, parent_id=self.last_event or self.ctx.root_event,
                               action=self.req.action, resource=self.gov.redactor.text(self.req.resource), **kw)
        self.last_event = event.id
        return event

    def begin(self) -> None:
        self.gov._ensure_started(self.ctx)
        self.emit(EventType.TOOL_REQUESTED, metadata={"tool": self.spec.tool, "args_digest": self.req.args_digest,
                                                      "request_id": self.req.request_id})
        if self.problem:
            self.block(PolicyIndeterminate, self.problem, Decision(effect=Effect.INDETERMINATE, reason=self.problem))
        if not self.gov.consent_enabled:
            return
        decision = self.gov.policy.evaluate(self.req, self.spec.policy)
        if decision.effect in (Effect.ALLOW, Effect.ASK):
            self.extra = self.gov._run_before_hooks(self.req, self.ctx)
        self.decision = self._combine(decision)
        self.emit(EventType.POLICY_EVALUATED, module="consent", decision=self.decision.effect.value,
                  policy_version=self.decision.policy_version,
                  metadata={"reason": self.decision.reason, "matched": self.decision.matched, "risk": self.decision.risk.value})

    def _combine(self, decision: Decision) -> Decision:
        effect = stricter(decision.effect, self.extra[0])
        return decision if effect is decision.effect else decision.model_copy(
            update={"effect": effect, "reason": self.extra[1], "source": "hook"})

    def block(self, error: type, reason: str, decision: Optional[Decision] = None) -> None:
        decision = decision or self.decision
        event = self.emit(EventType.ACTION_BLOCKED, module="consent", decision=decision.effect.value if decision else None,
                          policy_version=decision.policy_version if decision else None, outcome="blocked",
                          metadata={"reason": reason, "code": error.code})  # type: ignore[attr-defined]
        self._record(event, "blocked", decision)
        self.finish("blocked")
        raise error(f"{self.req.action} on {self.gov.redactor.text(self.req.resource)} was blocked: {reason}",
                    decision=decision, request_id=self.request_id, execution_id=self.ctx.execution_id)

    def _record(self, event: GovernanceEvent, outcome: str, decision: Optional[Decision]) -> None:
        with self.ctx.lock:
            self.ctx.actions.append(ActionRecord(
                event_id=event.id, tool=self.spec.tool, action=self.req.action, resource=event.resource or "",
                decision=decision.effect.value if decision else None, outcome=outcome, at=event.timestamp))

    def gate(self) -> bool:
        """The last step before execution. True: go. False: consent is still needed."""
        gov = self.gov
        failure: Optional[Tuple[type, str]] = None
        if self.spec.resource_version:
            try:
                changed = self._version() != self.req.resource_version
            except Exception as exc:
                self.block(PolicyIndeterminate, f"the resource could not be re-checked ({type(exc).__name__})")
            if changed:
                self.block(ApprovalInvalid, "the resource changed after the request was made")
        with gov.storage.transaction():
            if gov._closing.is_set():
                failure = (GovernanceUnavailable, "governance is shutting down")
            elif gov.consent_enabled:
                self.decision = self._combine(gov.policy.evaluate(self.req, self.spec.policy))
                effect = self.decision.effect
                if effect is Effect.INDETERMINATE:
                    failure = (PolicyIndeterminate, self.decision.reason)
                elif effect is Effect.DENY:
                    failure = (ActionDenied, self.decision.reason)
                elif effect is Effect.ASK or self.token:
                    try:
                        self.grant = gov.consent.use_grant(self.req, token=self.token, request_id=self.request_id)
                    except ApprovalInvalid as exc:
                        failure = (ApprovalInvalid, exc.message)
                    else:
                        if self.grant is None:
                            return False
                        self.decision = self.decision.model_copy(update={"effect": Effect.ALLOW, "source": "consent",
                                                                         "grant_id": self.grant.id,
                                                                         "reason": f"{self.grant.kind.value} consent from {self.grant.granted_by}"})
            if failure is None and self.key:
                holder = gov.storage.claim_key(self.key, self.ctx.execution_id)
                if holder:
                    self.key = None
                    raise_dup = f"an operation with this idempotency key already ran or is running ({holder})"
                    if self.grant and self.grant.kind is GrantKind.ONCE:
                        gov.consent._save_grant(self.grant)  # the approval was not used
                    failure = (DuplicateExecution, raise_dup)
            if failure is None:
                self.emit(EventType.ACTION_ALLOWED, module="consent" if gov.consent_enabled else "core",
                          decision=self.decision.effect.value if self.decision else None,
                          policy_version=self.decision.policy_version if self.decision else None,
                          metadata={"grant_id": self.grant.id if self.grant else None,
                                    "reason": self.decision.reason if self.decision else "consent module is not enabled"})
        if failure:
            self.block(*failure)
        return True

    def ask(self) -> ApprovalRequest:
        assert self.decision
        request = self.gov.consent.create_request(self.req, self.decision, self.gov._agent_names.get(self.ctx.agent_id))
        self.request_id = request.id
        return request

    def check_wait(self, deadline: float) -> bool:
        """True once approved; raises if the request ended any other way."""
        assert self.request_id
        request = self.gov.consent.get_request(self.request_id)
        if request.status is RequestStatus.APPROVED:
            return True
        if request.status is RequestStatus.DENIED:
            self.block(ConsentDenied, f"{request.resolved_by} denied it" + (f": {request.resolution_reason}" if request.resolution_reason else ""))
        if request.status in (RequestStatus.EXPIRED, RequestStatus.CANCELLED):
            self.block(ConsentExpired, "nobody approved it in time")
        if self.gov._closing.is_set():
            self.block(GovernanceUnavailable, "governance shut down while waiting for approval")
        if time.monotonic() >= deadline:
            self.block(ConsentExpired, "nobody approved it in time")
        return False

    def apply(self, answer: Any) -> None:
        if answer is None:
            return
        if isinstance(answer, bool):
            answer = ApprovalDecision(approved=answer)
        if not isinstance(answer, ApprovalDecision):
            self.gov.consent.cancel(self.request_id or "", "approval handler gave an unusable decision")
            self.block(PolicyIndeterminate, "the approval handler returned something other than a decision")
        assert self.request_id
        principal = Principal(id=self.ctx.user_id or "approval_handler", role="user" if self.ctx.user_id else "admin")
        try:
            self.gov.consent.resolve(self.request_id, answer, principal)
        except ConsentStateError as exc:
            if self.gov.consent.get_request(self.request_id).status is RequestStatus.PENDING:
                self.gov.consent.cancel(self.request_id, "approval handler gave an unusable decision")
                self.block(PolicyIndeterminate, f"the approval handler's decision could not be used: {exc.message}")
            # otherwise someone already answered elsewhere; their answer stands

    # -- after execution
    def succeeded(self, result: Any) -> None:
        gov = self.gov
        try:
            revoked = bool(self.grant and self.grant.kind is not GrantKind.ONCE and gov.consent.is_revoked(self.grant.id))
            event = self.emit(EventType.ACTION_EXECUTED, decision=self.decision.effect.value if self.decision else None,
                              outcome="executed", metadata={"revoked_during_execution": True} if revoked else {})
            self._record(event, "executed", self.decision)
            if self.key:
                gov.storage.settle_key(self.key, "done")
        except Exception as exc:
            raise RecordingError(f"{self.req.action} ran, but its outcome could not be recorded: {exc}", result=result) from exc
        payload = {"execution_id": self.ctx.execution_id, "action": self.req.action, "tool": self.spec.tool,
                   "resource": self.req.resource, "outcome": "executed"}
        if gov.proof_enabled and self.spec.evidence:
            try:
                gov._capture(self, result, event)
            except Exception as exc:
                self._gap(f"evidence from {self.spec.tool} could not be captured ({type(exc).__name__})")
        gov._run_after_hooks(payload, result, self)
        try:
            self.finish("completed")
        except StorageError as exc:
            raise RecordingError(f"{self.req.action} ran, but its outcome could not be recorded: {exc.message}", result=result) from exc

    def _gap(self, message: str) -> None:
        self.ctx.warn(message)
        self.ctx.gaps.append(message)
        try:
            self.emit(EventType.EVIDENCE_FAILED, module="proof", outcome="failed", metadata={"reason": message})
        except StorageError as exc:
            log.error("could not record an evidence failure: %s", exc)

    def failed(self, exc: BaseException) -> None:
        unknown = isinstance(exc, (ToolTimeout, asyncio.CancelledError, KeyboardInterrupt))
        outcome = "unknown" if unknown else "failed"
        try:
            event = self.emit(EventType.ACTION_FAILED, decision=self.decision.effect.value if self.decision else None,
                              outcome=outcome, metadata={"error": type(exc).__name__,
                                                         "message": self.gov.redactor.text(str(exc))[:300]})
            self._record(event, outcome, self.decision)
            if self.key:  # after an unknown outcome the key stays claimed so a retry cannot double-run
                self.gov.storage.settle_key(self.key, "unknown" if unknown else None)
            for hook in self.gov.hooks._error:
                hook(self.req, exc)
        except Exception as record_exc:
            raise RecordingError(f"{self.req.action} started and failed, and that could not be recorded: {record_exc}",
                                 error=exc) from exc
        self.finish("failed")

    def finish(self, status: str) -> None:
        if self.standalone:
            self.gov._end_execution(self.ctx, status)


class Hooks:
    """Middleware registration. `before_execution` can only make a decision stricter."""

    def __init__(self) -> None:
        self._before: List[Callable[[GovernanceRequest], Any]] = []
        self._after: List[Callable[[Dict[str, Any], Any], Any]] = []
        self._error: List[Callable[[GovernanceRequest, BaseException], Any]] = []
        self._approval: List[Callable[[ApprovalRequest], Any]] = []
        self._evidence: List[Callable[[Dict[str, Any], Any], Any]] = []
        self._output: List[Callable[[EvidenceReceipt], Any]] = []

    def before_execution(self, fn: Any) -> Any:
        self._before.append(fn); return fn

    def after_execution(self, fn: Any) -> Any:
        self._after.append(fn); return fn

    def on_error(self, fn: Any) -> Any:
        self._error.append(fn); return fn

    def on_approval_requested(self, fn: Any) -> Any:
        self._approval.append(fn); return fn

    def collect_evidence(self, fn: Any) -> Any:
        self._evidence.append(fn); return fn

    def on_receipt(self, fn: Any) -> Any:
        self._output.append(fn); return fn


class Governance:
    """Entry point. Runs in-process; nothing here needs a server, a cloud account or an LLM."""

    def __init__(self, modules: Sequence[str] = ("consent", "proof"), *, mode: str = "local",
                 data_dir: Union[str, Path] = ".governance", storage: Union[Storage, str, None] = None,
                 policy: Union[None, Policy, Dict[str, Any], Iterable[Union[Policy, Dict[str, Any]]]] = None,
                 user_id: Optional[str] = None, session_id: Optional[str] = None,
                 on_ask: str = "wait", approval_handler: Optional[ApprovalHandler] = None,
                 approval_timeout: float = 300.0, approval_validity: float = 300.0,
                 risk_rules: Iterable[Dict[str, str]] = (), evidence: Optional[EvidenceConfig] = None,
                 extractor: Optional[ClaimExtractor] = None, verifier: Optional[ClaimVerifier] = None,
                 check_links: bool = False, sign_receipts: bool = False, redact_patterns: Iterable[str] = ()) -> None:
        unknown = set(modules) - {"consent", "proof"}
        if unknown:
            raise ConfigurationError(f"unknown modules: {', '.join(sorted(unknown))}")
        if not modules:
            raise ConfigurationError("no modules enabled, so nothing would be governed. Use 'consent', 'proof' or both; "
                                     "to switch governance off, use your agent without the wrapper")
        if mode not in ("local", "memory"):
            raise ConfigurationError("mode must be 'local' (SQLite file) or 'memory' (nothing kept)")
        if on_ask not in ("wait", "raise"):
            raise ConfigurationError("on_ask must be 'wait' or 'raise'")
        self.modules = [m for m in ("consent", "proof") if m in modules]
        self.consent_enabled, self.proof_enabled = "consent" in modules, "proof" in modules
        directory = Path(data_dir) if mode == "local" else None
        if storage is None:
            storage = SQLiteStorage(str(directory / "governance.db") if directory else ":memory:")
        elif isinstance(storage, str):
            storage = SQLiteStorage(storage)
        self.storage: Storage = storage
        self.keyring = Keyring(directory / "keys" if directory else None)
        self.data_dir = directory
        self.redactor = Redactor(redact_patterns)
        self.user_id, self.session_id = user_id, session_id
        self.on_ask, self.approval_handler, self.approval_timeout = on_ask, approval_handler, approval_timeout
        policies = [] if policy is None else [policy] if isinstance(policy, (Policy, dict)) else list(policy)
        self.policy = PolicyEngine(storage, self.keyring, [parse_policy(p) for p in policies], RiskEngine(risk_rules))
        self.consent = ConsentEngine(storage, self.keyring, self.redactor, approval_timeout, approval_validity)
        self.evidence_config = evidence or EvidenceConfig()
        self.extractor: ClaimExtractor = extractor or HeuristicExtractor()
        self.verifier: ClaimVerifier = verifier or LexicalVerifier(self.redactor)
        self.check_links, self._fetch = check_links, fetch
        if sign_receipts:
            self.keyring.public_key()  # fail at startup, not at the first receipt
        self.sign_receipts = sign_receipts
        self.hooks = Hooks()
        self.plugins = PluginRegistry(self._plugin_changed, self.plugin_enabled)
        self._agent_names: Dict[str, str] = {}
        self._subscribers: List[Callable[[GovernanceEvent], None]] = []
        self._adapters: List[Tuple[Callable[[Any], bool], Callable[..., Any]]] = []
        self._closing = threading.Event()
        if self.evidence_config.retention_days is not None:
            storage.purge_evidence(now_iso(-86400 * self.evidence_config.retention_days))

    # -- events ------------------------------------------------------------------
    def _emit(self, type_: EventType, ctx: Optional[ExecutionContext], **kw: Any) -> GovernanceEvent:
        kw["metadata"] = self.redactor.value(kw.get("metadata") or {})
        event = GovernanceEvent(type=type_, **({} if ctx is None else dict(
            execution_id=ctx.execution_id, trace_id=ctx.trace_id, agent_id=ctx.agent_id, user_id=ctx.user_id,
            session_id=ctx.session_id)), **kw)
        self.storage.append_event(event.model_dump(mode="json"))
        for fn in self._subscribers:
            try:
                fn(event)
            except Exception:
                log.exception("event subscriber failed")
        return event

    def subscribe(self, fn: Callable[[GovernanceEvent], None]) -> None:
        """Observe orchestrator events. Exceptions are logged and cannot affect a decision."""
        self._subscribers.append(fn)

    # -- executions ----------------------------------------------------------------
    def _execution_doc(self, ctx: ExecutionContext, status: str, **kw: Any) -> Dict[str, Any]:
        return {"id": ctx.execution_id, "trace_id": ctx.trace_id, "agent_id": ctx.agent_id, "user_id": ctx.user_id,
                "session_id": ctx.session_id, "status": status, "started_at": ctx.started_at, "modules": self.modules,
                "sdk": "python", **kw}

    def _ensure_started(self, ctx: ExecutionContext) -> None:
        with ctx.lock:
            if ctx.started:
                return
            try:
                with self.storage.transaction():
                    self.storage.put_execution(self._execution_doc(ctx, "running"))
                    ctx.root_event = self._emit(EventType.AGENT_STARTED, ctx, metadata={"modules": self.modules}).id
            except StorageError as exc:
                raise GovernanceUnavailable(f"nothing was run because the audit store is unavailable: {exc.message}") from exc
            ctx.started = True

    def _end_execution(self, ctx: ExecutionContext, status: str, **kw: Any) -> None:
        self.storage.put_execution(self._execution_doc(ctx, status, ended_at=now_iso(), warnings=ctx.warnings, **kw))

    def _context(self, agent_id: Optional[str], require: bool) -> Tuple[ExecutionContext, bool]:
        ctx = _current.get()
        if ctx is not None:
            return ctx, False
        if require:
            raise ContextLost("this tool belongs to a protected agent but was called outside a run, so the user and "
                              "session are unknown. Call it through the agent, or wrap thread targets with "
                              "governance_os.propagate()")
        return ExecutionContext(agent_id or "default", self.user_id, self.session_id), True

    @contextmanager
    def execution(self, agent_id: str = "default", *, user_id: Optional[str] = None, session_id: Optional[str] = None,
                  purpose: Optional[str] = None) -> Iterator["Execution"]:
        """Group tool calls you make yourself into one execution. Call `finish(output)` for a receipt."""
        ctx = ExecutionContext(agent_id, user_id or self.user_id, session_id or self.session_id, purpose)
        self._ensure_started(ctx)
        run = Execution(self, ctx)
        reset = _current.set(ctx)
        try:
            yield run
        except BaseException as exc:
            self._fail_execution(ctx, exc)
            raise
        finally:
            _current.reset(reset)
        if run.result is None:
            self._end_execution(ctx, "completed")

    def _fail_execution(self, ctx: ExecutionContext, exc: BaseException) -> None:
        try:
            self._ensure_started(ctx)
            self._emit(EventType.AGENT_FAILED, ctx, parent_id=ctx.root_event, outcome="failed",
                       metadata={"error": type(exc).__name__, "message": str(exc)[:300]})
            if self.proof_enabled and (ctx.evidence or ctx.actions):
                self._make_receipt(ctx, [], None, "failed", ["The execution failed before producing a final output, so no claims were checked."])
            self._end_execution(ctx, "failed", error=type(exc).__name__)
        except Exception as record_exc:
            log.error("could not record a failed execution: %s", record_exc)

    # -- the pipeline -----------------------------------------------------------------
    def _start(self, spec: ToolSpec, fn: Callable[..., Any], args: tuple, kwargs: dict, agent_id: Optional[str],
               require_context: bool, token: Optional[str]) -> _Call:
        ctx, standalone = self._context(agent_id, require_context)
        if self._closing.is_set():
            raise GovernanceUnavailable("governance has been closed")
        call = _Call(self, spec, fn, args, kwargs, ctx, token)
        call.standalone = standalone
        call.begin()
        return call

    @staticmethod
    def _guard_storage(exc: StorageError) -> GovernanceUnavailable:
        return GovernanceUnavailable(f"nothing was run because the governance store failed: {exc.message}")

    def execute(self, spec: ToolSpec, fn: Callable[..., Any], args: tuple = (), kwargs: Optional[dict] = None, *,
                agent_id: Optional[str] = None, require_context: bool = False, approval_token: Optional[str] = None) -> Any:
        """Run `fn` under governance. This is the generic middleware insertion point."""
        try:
            call = self._start(spec, fn, args, kwargs or {}, agent_id, require_context, approval_token)
            while not call.gate():
                request = call.ask()
                self._notify(request)
                deadline = time.monotonic() + self.approval_timeout
                if self.approval_handler:
                    answer = self._ask_handler(call, request)
                    if inspect.isawaitable(answer):
                        answer.close()  # type: ignore[attr-defined]
                        call.block(PolicyIndeterminate, "an async approval handler needs an async tool")
                    call.apply(answer)
                self._maybe_raise(call)
                delay = 0.02
                while not call.check_wait(deadline):
                    time.sleep(delay)
                    delay = min(delay * 1.5, 0.5)
        except StorageError as exc:
            raise self._guard_storage(exc) from exc
        try:
            result = self._run_with_timeout(call) if spec.timeout else fn(*call.args, **call.kwargs)
        except BaseException as exc:
            call.failed(exc)
            raise
        if inspect.isawaitable(result):
            return self._await_result(call, result)
        call.succeeded(result)
        return result

    async def execute_async(self, spec: ToolSpec, fn: Callable[..., Any], args: tuple = (), kwargs: Optional[dict] = None, *,
                            agent_id: Optional[str] = None, require_context: bool = False,
                            approval_token: Optional[str] = None) -> Any:
        try:
            call = self._start(spec, fn, args, kwargs or {}, agent_id, require_context, approval_token)
            while not call.gate():
                request = call.ask()
                self._notify(request)
                deadline = time.monotonic() + self.approval_timeout
                if self.approval_handler:
                    answer = self._ask_handler(call, request)
                    if inspect.isawaitable(answer):
                        try:
                            answer = await asyncio.wait_for(answer, self.approval_timeout)
                        except asyncio.TimeoutError:
                            self.consent.cancel(request.id, "approval handler timed out")
                            call.block(ConsentExpired, "nobody approved it in time")
                        except Exception as exc:
                            self.consent.cancel(request.id, "approval handler failed")
                            call.block(PolicyIndeterminate, f"the approval handler failed ({type(exc).__name__})")
                    call.apply(answer)
                self._maybe_raise(call)
                delay = 0.02
                while not call.check_wait(deadline):
                    await asyncio.sleep(delay)
                    delay = min(delay * 1.5, 0.5)
        except StorageError as exc:
            raise self._guard_storage(exc) from exc
        try:
            result = fn(*call.args, **call.kwargs)
        except BaseException as exc:
            call.failed(exc)
            raise
        if inspect.isawaitable(result):
            return await self._await_result(call, result)
        call.succeeded(result)
        return result

    async def _await_result(self, call: _Call, awaitable: Any) -> Any:
        try:
            if call.spec.timeout:
                try:
                    result = await asyncio.wait_for(awaitable, call.spec.timeout)
                except asyncio.TimeoutError:
                    raise ToolTimeout(f"{call.spec.tool} did not finish within {call.spec.timeout}s; "
                                      "it may still have taken effect") from None
            else:
                result = await awaitable
        except BaseException as exc:
            call.failed(exc)
            raise
        call.succeeded(result)
        return result

    @staticmethod
    def _run_with_timeout(call: _Call) -> Any:
        box: Dict[str, Any] = {}

        def target() -> None:
            try:
                box["result"] = call.fn(*call.args, **call.kwargs)
            except BaseException as exc:
                box["error"] = exc
        thread = threading.Thread(target=contextvars.copy_context().run, args=(target,), daemon=True)
        thread.start()
        thread.join(call.spec.timeout)
        if thread.is_alive():
            raise ToolTimeout(f"{call.spec.tool} did not finish within {call.spec.timeout}s; it may still complete")
        if "error" in box:
            raise box["error"]
        return box["result"]

    def _ask_handler(self, call: _Call, request: ApprovalRequest) -> Any:
        assert self.approval_handler
        try:
            return self.approval_handler(request)
        except Exception as exc:
            self.consent.cancel(request.id, "approval handler failed")
            call.block(PolicyIndeterminate, f"the approval handler failed ({type(exc).__name__})")

    def _maybe_raise(self, call: _Call) -> None:
        if self.on_ask == "raise":
            assert call.request_id
            if self.consent.get_request(call.request_id).status is RequestStatus.PENDING:
                call.block(ConsentRequired, f"it needs approval (request {call.request_id})")

    def _notify(self, request: ApprovalRequest) -> None:
        for hook in self.hooks._approval:
            try:
                hook(request)
            except Exception:
                log.exception("approval hook failed")
        if not self.approval_handler and self.on_ask == "wait":
            where = f" --data-dir {self.data_dir}" if self.data_dir else ""
            log.warning("%s wants to run %s on %s and is waiting for approval.%s", request.agent_name or request.agent_id,
                        request.action, self.redactor.text(request.resource),
                        f" Approve with: governance-os approve {request.id}{where}" if self.data_dir else "")

    # -- hooks and plugins ----------------------------------------------------------------
    def _run_before_hooks(self, req: GovernanceRequest, ctx: ExecutionContext) -> Tuple[Effect, str]:
        worst: Tuple[Effect, str] = (Effect.ALLOW, "")

        def consider(answer: Any, who: str) -> None:
            nonlocal worst
            if answer is None:
                return
            if isinstance(answer, Decision):
                answer = {"effect": answer.effect, "reason": answer.reason}
            try:
                effect = Effect(answer["effect"])
                reason = f"{who}: {str(answer.get('reason') or 'no reason given')[:300]}"
            except Exception:
                effect, reason = Effect.INDETERMINATE, f"{who} returned a malformed decision"
            if stricter(worst[0], effect) is not worst[0]:
                worst = (effect, reason)
        for hook in self.hooks._before:
            try:
                consider(hook(req), getattr(hook, "__name__", "hook"))
            except Exception as exc:
                consider({"effect": Effect.INDETERMINATE, "reason": f"failed with {type(exc).__name__}"},
                         getattr(hook, "__name__", "hook"))
        for item in self.plugins.with_hook("before_execution"):
            payload = req.model_dump(mode="json", exclude={"args_digest"} | (set() if "args.read" in item.granted else {"args_preview"}))
            try:
                consider(self.plugins.call(item, "before_execution", payload), f"plugin {item.manifest.id}")
            except GovernanceError as exc:
                self._plugin_error(ctx, item, exc)
                consider({"effect": Effect.INDETERMINATE, "reason": exc.message}, "governance")
        return worst

    def _plugin_error(self, ctx: ExecutionContext, item: Registered, exc: GovernanceError) -> None:
        ctx.warn(exc.message)
        try:
            self._emit(EventType.PLUGIN_ERROR, ctx, module="plugin", outcome="failed",
                       metadata={"plugin": item.manifest.id, "message": exc.message})
        except StorageError as storage_exc:
            log.error("could not record a plugin error: %s", storage_exc)

    def _run_after_hooks(self, payload: Dict[str, Any], result: Any, call: _Call) -> None:
        ctx = call.ctx
        for hook in self.hooks._after:
            try:
                hook(payload, result)
            except Exception as exc:
                ctx.warn(f"after_execution hook failed ({type(exc).__name__})")
        if self.proof_enabled:
            for hook in self.hooks._evidence:
                try:
                    for capture in hook(payload, result) or []:
                        self._store_evidence(ctx, capture, captured_by="application", method=payload["tool"], parent=call.last_event)
                except Exception as exc:
                    call._gap(f"evidence hook failed ({type(exc).__name__})")
        for name in ("after_execution", "collect_evidence"):
            for item in self.plugins.with_hook(name):
                if name == "collect_evidence" and not self.proof_enabled:
                    continue
                data = dict(payload)
                if "output.read" in item.granted:
                    data["result"] = self.redactor.value(safe_jsonable(result))
                try:
                    answer = self.plugins.call(item, name, data) or []
                    if not isinstance(answer, list) or not all(isinstance(a, dict) for a in answer):
                        raise GovernanceError(f"plugin {item.manifest.id} returned malformed data from {name}")
                    for entry in answer[:20]:
                        if name == "after_execution":
                            self._emit(EventType.PLUGIN_EVENT, ctx, module="plugin", parent_id=call.last_event,
                                       metadata={"plugin": item.manifest.id, "data": safe_jsonable(entry)})
                        else:
                            self._store_evidence(ctx, self._capture_from(entry), captured_by=f"plugin:{item.manifest.id}",
                                                 method=payload["tool"], parent=call.last_event)
                except GovernanceError as exc:
                    self._plugin_error(ctx, item, exc)
                except Exception as exc:
                    self._plugin_error(ctx, item, GovernanceError(f"plugin {item.manifest.id} sent invalid data ({type(exc).__name__})"))

    @staticmethod
    def _capture_from(entry: Dict[str, Any]) -> Capture:
        if not isinstance(entry.get("text"), str) or not isinstance(entry.get("source_id"), str):
            raise GovernanceError("evidence needs text and source_id")
        return Capture(SourceType(entry.get("source_type", "tool_result")), entry["source_id"], entry["text"],
                       source_url=entry.get("source_url"), title=entry.get("title"),
                       completeness=entry.get("completeness", "partial"))

    def register_plugin(self, plugin: Any, *, trusted: bool = False, grant: Sequence[str] = (),
                        config: Optional[Dict[str, Any]] = None) -> PluginManifest:
        """In-process plugins need trusted=True. Use ProcessPlugin([...]) for anything you have not reviewed."""
        self._require_outside("register plugins")
        return self.plugins.register(plugin, trusted=trusted, grant=grant, config=config)

    def _plugin_changed(self, item: Registered, active: bool) -> None:
        m = item.manifest
        self.storage.put_doc("plugins", m.id, {
            **m.model_dump(mode="json", exclude={"config_schema"}), "granted": item.granted, "hooks": item.hooks,
            "isolated": item.isolated, "active": active, "last_error": item.last_error})

    def plugin_enabled(self, plugin_id: str) -> bool:
        """Disabled only by an authentic administrative record; a forged or damaged one is ignored."""
        value = self.storage.get_meta(f"plugin-disabled:{plugin_id}")
        return not (value and self.keyring.check("plugin-disabled", plugin_id, value))

    def set_plugin_enabled(self, plugin_id: str, enabled: bool, *, actor: str) -> None:
        self._require_outside("change plugins")
        with self.storage.transaction():
            self.storage.set_meta(f"plugin-disabled:{plugin_id}", "" if enabled else self.keyring.mac("plugin-disabled", plugin_id))
            self._emit(EventType.POLICY_CHANGED, None, module="plugin", outcome="enabled" if enabled else "disabled",
                       metadata={"plugin": plugin_id, "by": actor})

    # -- proof -----------------------------------------------------------------------------
    def _capture(self, call: _Call, result: Any, event: GovernanceEvent) -> None:
        if inspect.isgenerator(result) or inspect.isasyncgen(result):
            call._gap(f"{call.spec.tool} returned a stream, which is not captured")
            return
        info = {"tool": call.spec.tool, "action": call.req.action, "resource": call.req.resource, "source_type": call.spec.source_type}
        mapper = call.spec.evidence if callable(call.spec.evidence) else default_mapper
        captures = mapper(result, info) or []
        captures = captures if isinstance(captures, list) else [captures]
        if len(captures) > MAX_ITEMS:
            call._gap(f"{call.spec.tool} returned {len(captures)} items; only the first {MAX_ITEMS} were recorded")
        args = safe_jsonable(call.named)
        for capture in captures[:MAX_ITEMS]:
            self._store_evidence(call.ctx, capture, captured_by="runtime", method=call.spec.tool, parent=event.id,
                                 echo=echoes_input(capture.text, args))

    def _store_evidence(self, ctx: Optional[ExecutionContext], capture: Capture, *, captured_by: str, method: str,
                        parent: Optional[str], echo: bool = False) -> EvidenceItem:
        from .models import Observation
        if echo:
            capture.observation = Observation.MODEL_INTERPRETATION
            capture.metadata = {**capture.metadata, "echoes_input": True}
        live = to_live(capture, config=self.evidence_config, redactor=self.redactor,
                       execution_id=ctx.execution_id if ctx else None, agent_id=ctx.agent_id if ctx else None,
                       user_id=ctx.user_id if ctx else self.user_id, captured_by=captured_by, retrieval_method=method,
                       provenance=[p for p in (ctx.root_event if ctx else None, parent) if p])
        item = live.item
        meta: Dict[str, Any] = {"evidence_id": item.id, "content_hash": item.content_hash, "captured_by": captured_by,
                                "source_type": item.source_type.value, "completeness": item.completeness}
        with self.storage.transaction():
            earlier = next((e for e in (ctx.evidence if ctx else []) if e.item.source_id == item.source_id
                            and e.item.content_hash == item.content_hash and e.item.captured_by == captured_by), None)
            if earlier:
                meta.update(evidence_id=earlier.item.id, repeated_retrieval=True)
            else:
                before = self.storage.list_evidence(source_id=item.source_id, user_id=item.user_id, limit=1)
                if before and before[0]["content_hash"] != item.content_hash:
                    item.metadata["changed_since"] = before[0]["retrieved_at"]
                self.storage.put_evidence(item.model_dump(mode="json"))
            self._emit(EventType.SOURCE_RETRIEVED, ctx, module="proof", parent_id=parent, resource=item.source_id,
                       outcome="recorded", metadata=meta)
        if earlier:
            return earlier.item
        if ctx:
            with ctx.lock:
                ctx.evidence.append(live)
        return item

    def register_evidence(self, evidence: Union[Capture, Dict[str, Any]]) -> EvidenceItem:
        """Record a source your application fetched itself. Labelled as asserted, not observed.
        Called from inside an agent run, it is attributed to the agent and cannot support claims."""
        self._need("proof")
        ctx = _current.get()
        if isinstance(evidence, dict):
            evidence = self._capture_from({"completeness": "full", **evidence})
        return self._store_evidence(ctx, evidence, captured_by="agent" if ctx else "application",
                                    method="register_evidence", parent=ctx.root_event if ctx else None)

    def verify_claims(self, claims: Sequence[Union[str, Claim]], evidence: Optional[Sequence[EvidenceItem]] = None) -> List[Claim]:
        """Check claims against this execution's evidence, or against stored excerpts you pass in."""
        self._need("proof")
        items = [c if isinstance(c, Claim) else Claim(text=c) for c in claims]
        ctx = _current.get()
        live = [LiveEvidence(e, e.excerpt or "") for e in evidence] if evidence is not None else (ctx.evidence if ctx else [])
        return self.verifier.verify(items, live)

    def _verify(self, ctx: ExecutionContext, claims: List[Claim]) -> List[Claim]:
        try:
            claims = self.verifier.verify(claims, list(ctx.evidence))
        except Exception as exc:
            ctx.gaps.append(f"claim verification failed ({type(exc).__name__})")
            return [c.model_copy(update={"status": ClaimStatus.NOT_CHECKED, "explanation": "verification failed"}) for c in claims]
        known = {e.item.id for e in ctx.evidence}
        for item in self.plugins.with_hook("verify_claims"):
            sources = [{**e.item.model_dump(mode="json", exclude={"excerpt"}),
                        **({"text": self.redactor.text(e.text)} if "evidence.read" in item.granted else {})} for e in ctx.evidence]
            try:
                answers = self.plugins.call(item, "verify_claims", {
                    "claims": [{"claim_id": c.claim_id, "text": c.text, "status": c.status.value} for c in claims], "evidence": sources})
                by_id = {a["claim_id"]: a for a in answers or []}
                updated = []
                for c in claims:
                    a = by_id.get(c.claim_id)
                    if a:
                        ids = [i for i in a.get("evidence_ids", []) if i in known]
                        status = ClaimStatus(a["status"])
                        if status in (ClaimStatus.SUPPORTED, ClaimStatus.PARTIALLY_SUPPORTED, ClaimStatus.CONTRADICTED) and not ids:
                            raise GovernanceError(f"plugin {item.manifest.id} reached a verdict without citing captured evidence")
                        c = c.model_copy(update={"status": status, "evidence_ids": ids, "supporting": [], "contradicting": [],
                                                 "method": f"plugin:{item.manifest.id}", "verified_at": now_iso(),
                                                 "explanation": self.redactor.text(str(a.get("explanation", "")))[:500]})
                    updated.append(c)
                claims = updated
            except GovernanceError as exc:
                self._plugin_error(ctx, item, exc)
            except Exception as exc:
                self._plugin_error(ctx, item, GovernanceError(f"plugin {item.manifest.id} sent invalid assessments ({type(exc).__name__})"))
        return claims

    def _make_receipt(self, ctx: ExecutionContext, claims: List[Claim], text: Optional[str], status: str,
                      extra_limits: Sequence[str] = ()) -> EvidenceReceipt:
        urls = list(dict.fromkeys([*(find_urls(text) if text else []), *(u for c in claims for u in c.citations)]))
        citations = check_citations(urls[:50], claims, ctx.evidence, network=self.check_links, fetcher=self._fetch)
        limits = [*extra_limits, *ctx.gaps]
        if text is not None and not claims:
            limits.append("No assessable claims were found in the output.")
        if claims and not urls:
            limits.append("The output contained no citations.")
        if not self.check_links and urls:
            limits.append("Cited links were not opened to check that they work.")
        if len(urls) > 50:
            limits.append("Only the first 50 citations were checked.")
        receipt = EvidenceReceipt(
            execution_id=ctx.execution_id, agent_id=ctx.agent_id, user_id=ctx.user_id, execution_status=status,
            output_hash=sha256_hex(text) if text is not None else None,
            extraction_method=getattr(self.extractor, "name", type(self.extractor).__name__), claims=claims,
            sources=[e.item for e in ctx.evidence], citations=citations, actions=list(ctx.actions),
            provenance=self._provenance(ctx, claims, text), summary=summarise(claims),
            limitations=[*limits, *DEFAULTS["limitations"]])
        receipt = seal(receipt, self.keyring if self.sign_receipts else None)
        with self.storage.transaction():
            self.storage.put_receipt(receipt.model_dump(mode="json"))
            for c in claims:
                self._emit(EventType.CLAIM_EXTRACTED, ctx, module="proof", parent_id=ctx.root_event, metadata={"claim_id": c.claim_id})
                if c.status is not ClaimStatus.NOT_CHECKED:
                    self._emit(EventType.CLAIM_VERIFIED, ctx, module="proof", outcome=c.status.value,
                               metadata={"claim_id": c.claim_id, "evidence_ids": c.evidence_ids, "method": c.method})
            self._emit(EventType.EVIDENCE_GENERATED, ctx, module="proof", metadata={"sources": len(ctx.evidence), "claims": len(claims)})
            self._emit(EventType.RECEIPT_CREATED, ctx, module="proof", outcome="created",
                       metadata={"receipt_id": receipt.receipt_id, "receipt_hash": receipt.integrity.receipt_hash})
        return receipt

    @staticmethod
    def _provenance(ctx: ExecutionContext, claims: List[Claim], text: Optional[str]) -> Dict[str, List[Dict[str, Any]]]:
        nodes: List[Dict[str, Any]] = [{"id": ctx.root_event or ctx.execution_id, "kind": "execution", "label": ctx.agent_id}]
        edges: List[Dict[str, Any]] = []
        root = nodes[0]["id"]
        for a in ctx.actions:
            nodes.append({"id": a.event_id, "kind": "action", "label": a.action, "outcome": a.outcome})
            edges.append({"from": root, "to": a.event_id, "kind": "invoked"})
        known = {n["id"] for n in nodes}
        for e in ctx.evidence:
            nodes.append({"id": e.item.id, "kind": "source", "label": e.item.title or e.item.source_id, "observation": e.item.observation.value})
            parent = next((p for p in reversed(e.item.provenance) if p in known), root)
            edges.append({"from": parent, "to": e.item.id, "kind": "retrieved"})
        if text is not None:
            nodes.append({"id": f"output:{ctx.execution_id}", "kind": "output", "label": "Final response", "observation": "model_interpretation"})
            edges.append({"from": root, "to": f"output:{ctx.execution_id}", "kind": "produced"})
        for c in claims:
            nodes.append({"id": c.claim_id, "kind": "claim", "label": c.text[:120], "status": c.status.value})
            edges.append({"from": f"output:{ctx.execution_id}", "to": c.claim_id, "kind": "states"})
            contra = {x.evidence_id for x in c.contradicting}
            edges.extend({"from": i, "to": c.claim_id, "kind": "contradicts" if i in contra else "supports"} for i in c.evidence_ids)
        return {"nodes": nodes, "edges": edges}

    def _finish_run(self, ctx: ExecutionContext, output: Any, coverage: Optional[Coverage]) -> GovernedResult:
        self._ensure_started(ctx)
        receipt, status = None, "completed"
        if self.proof_enabled:
            try:
                text = output_text(output)
                if text is None:
                    ctx.gaps.append("The output is not text, so no claims were extracted.")
                claims: List[Claim] = []
                try:
                    claims = self.extractor.extract(text) if text else []
                except Exception as exc:
                    ctx.gaps.append(f"claim extraction failed ({type(exc).__name__})")
                claims = [c.model_copy(update={"text": self.redactor.text(c.text)}) for c in self._verify(ctx, claims)]
                if self.evidence_config.store == "none":
                    claims = [c.model_copy(update={"supporting": [], "contradicting": []}) for c in claims]
                receipt = self._make_receipt(ctx, claims, text, status)
                for hook in self.hooks._output:
                    try:
                        hook(receipt)
                    except Exception as exc:
                        ctx.warn(f"on_receipt hook failed ({type(exc).__name__})")
            except Exception as exc:
                status = "partial"
                ctx.warn(f"no evidence receipt was created ({type(exc).__name__})")
                try:
                    self._emit(EventType.RECEIPT_FAILED, ctx, module="proof", outcome="failed", metadata={"error": type(exc).__name__})
                except StorageError:
                    pass
        try:
            self._emit(EventType.AGENT_FINISHED, ctx, parent_id=ctx.root_event, outcome=status)
            self._end_execution(ctx, status, receipt_id=receipt.receipt_id if receipt else None)
        except StorageError as exc:
            raise RecordingError(f"the agent finished, but that could not be recorded: {exc.message}", result=output) from exc
        return GovernedResult(output=output, execution_id=ctx.execution_id, audit_id=ctx.execution_id, status=status,
                              evidence=[e.item for e in ctx.evidence], receipt=receipt, actions=list(ctx.actions),
                              warnings=[*ctx.warnings, *(g for g in ctx.gaps if g not in ctx.warnings)],
                              coverage=coverage, modules=list(self.modules))

    # -- public operations --------------------------------------------------------------------
    def _need(self, module: str) -> None:
        if module not in self.modules:
            raise ConfigurationError(f"the {module} module is not enabled")

    @staticmethod
    def _require_outside(what: str) -> None:
        if _current.get() is not None:
            raise AuthorizationError(f"an agent cannot {what}; this was called from inside an agent run")

    def evaluate(self, action: str, resource: str = "unspecified", *, agent_id: str = "default",
                 user_id: Optional[str] = None, session_id: Optional[str] = None) -> Decision:
        """What the policy says right now. Informational: it does not authorise or execute anything."""
        self._need("consent")
        return self.policy.evaluate(GovernanceRequest(
            action=action, resource=normalize_resource(resource), agent_id=agent_id,
            user_id=user_id or self.user_id, session_id=session_id or self.session_id))

    def set_policy(self, policy: Union[Policy, Dict[str, Any]], *, actor: str) -> int:
        self._require_outside("change policy")
        parsed = parse_policy(policy)
        with self.storage.transaction():
            version = self.policy.put(parsed, actor)
            self._emit(EventType.POLICY_CHANGED, None, module="consent", outcome="saved",
                       metadata={"policy_id": parsed.id, "version": version, "by": actor})
        return version

    def delete_policy(self, policy_id: str, *, actor: str) -> None:
        self._require_outside("change policy")
        with self.storage.transaction():
            if not self.policy.delete(policy_id):
                raise NotFoundError(f"no stored policy {policy_id}")
            self._emit(EventType.POLICY_CHANGED, None, module="consent", outcome="deleted", metadata={"policy_id": policy_id, "by": actor})

    def list_policies(self) -> List[Dict[str, Any]]:
        return [*({"source": "code", "version": None, "policy": p.model_dump(mode="json", exclude_none=True)}
                  for p in self.policy.code_policies),
                *({"source": "stored", "version": v, "policy": json.loads(b)} for _, b, v in self.storage.policy_rows())]

    def request_consent(self, action: str, resource: str = "unspecified", *, agent_id: str = "default",
                        user_id: Optional[str] = None, session_id: Optional[str] = None,
                        purpose: Optional[str] = None) -> ApprovalRequest:
        """Ask ahead of time. Approve it for a session or duration: a one-time approval binds to exact
        arguments, which are not known yet."""
        self._need("consent")
        req = GovernanceRequest(action=action, resource=normalize_resource(resource), agent_id=agent_id,
                                user_id=user_id or self.user_id, session_id=session_id or self.session_id, purpose=purpose)
        decision = self.policy.evaluate(req)
        if decision.effect in (Effect.DENY, Effect.INDETERMINATE):
            raise ActionDenied(f"consent cannot be requested: {decision.reason}", decision=decision)
        return self.consent.create_request(req, decision, self._agent_names.get(agent_id))

    def resolve_consent(self, request_id: str, decision: Union[ApprovalDecision, bool], *,
                        principal: Principal) -> Tuple[ApprovalRequest, Optional[ConsentGrant], Optional[str]]:
        """Record a human's answer. The caller is responsible for having authenticated `principal`."""
        self._require_outside("resolve a consent request")
        if isinstance(decision, bool):
            decision = ApprovalDecision(approved=decision)
        return self.consent.resolve(request_id, decision, principal)

    def revoke_consent(self, grant_id: str, *, principal: Principal) -> ConsentGrant:
        return self.consent.revoke(grant_id, principal)

    def list_grants(self, *, user_id: Optional[str] = None) -> List[ConsentGrant]:
        return self.consent.grants(user_id=self._scope(user_id))

    def pending_requests(self, *, user_id: Optional[str] = None) -> List[ApprovalRequest]:
        self.consent.sweep()
        return [ApprovalRequest.model_validate(r) for r in self.storage.list_requests(status="pending", user_id=self._scope(user_id))]

    def _scope(self, user_id: Optional[str]) -> Optional[str]:
        """Inside a run, reads are limited to that run's user."""
        ctx = _current.get()
        if ctx is None:
            return user_id
        if user_id is not None and user_id != ctx.user_id:
            raise AuthorizationError("an agent cannot read another user's records")
        return ctx.user_id if ctx.user_id is not None else "\0none"

    def get_receipt(self, receipt_id: str, *, user_id: Optional[str] = None) -> EvidenceReceipt:
        rows = self.storage.list_receipts(id=receipt_id, user_id=self._scope(user_id))
        if not rows:
            raise NotFoundError(f"no receipt {receipt_id}")
        return EvidenceReceipt.model_validate(rows[0])

    def get_audit(self, execution_id: str, *, user_id: Optional[str] = None) -> List[Dict[str, Any]]:
        return self.storage.list_events(execution_id=execution_id, user_id=self._scope(user_id), limit=10_000)

    def export_audit(self, *, user_id: Optional[str] = None) -> str:
        """All matching events as a JSON document."""
        out: List[Dict[str, Any]] = []
        after = 0
        while True:
            page = self.storage.list_events(user_id=self._scope(user_id), after_seq=after, limit=5000)
            if not page:
                return json.dumps({"exported_at": now_iso(), "integrity": self.storage.verify_chain(), "events": out}, indent=2)
            out.extend(page)
            after = page[-1]["seq"]

    def verify_audit(self) -> Dict[str, Any]:
        return self.storage.verify_chain()

    # -- wrapping (implemented in agents.py) -----------------------------------------------------
    def protect(self, agent: Any, **options: Any) -> Any:
        from .agents import protect
        return protect(self, agent, **options)

    def protect_tool(self, tool: Any, **options: Any) -> Any:
        from .agents import protect_tool
        return protect_tool(self, tool, **options)

    def tool(self, **options: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator form of protect_tool."""
        return lambda fn: self.protect_tool(fn, **options)

    def register_adapter(self, matches: Callable[[Any], bool], wrap: Callable[..., Any]) -> None:
        """Teach `protect` about a framework's tool type: wrap(governance, tool, **options) -> tool."""
        self._adapters.append((matches, wrap))

    # -- external callers (the HTTP API) ------------------------------------------------------------
    def authorize(self, action: str, resource: str = "unspecified", args: Optional[Dict[str, Any]] = None, *,
                  agent_id: str, user_id: Optional[str] = None, session_id: Optional[str] = None, tool: Optional[str] = None,
                  purpose: Optional[str] = None, approval_token: Optional[str] = None) -> "Permit":
        """Gate an action that some other process will run. Raises if blocked or if approval is needed.

        Enforcement is cooperative: this cannot stop a caller that ignores the answer. The caller must
        report back with `permit.complete(...)`; until then the outcome is unknown."""
        def external(**_: Any) -> None: ...
        ctx = ExecutionContext(agent_id, user_id or self.user_id, session_id or self.session_id, purpose)
        spec = ToolSpec(tool=tool or action, action=action, resource=lambda **_: resource)
        try:
            call = _Call(self, spec, external, (), dict(args or {}), ctx, approval_token)
            call.standalone = True
            call.begin()
            if not call.gate():
                call.ask()
                call.block(ConsentRequired, f"it needs approval (request {call.request_id})")
        except StorageError as exc:
            raise self._guard_storage(exc) from exc
        return Permit(call)

    def close(self) -> None:
        """Stop accepting work. Calls waiting for approval are blocked, not executed."""
        self._closing.set()
        self.plugins.close()

    def __enter__(self) -> "Governance":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class Permit:
    """A single authorised external action, waiting for its outcome to be reported."""

    def __init__(self, call: _Call) -> None:
        self._call, self._done, self._lock = call, False, threading.Lock()
        self.execution_id = call.ctx.execution_id

    def complete(self, *, result: Any = None, error: Optional[str] = None) -> None:
        with self._lock:
            if self._done:
                raise ConsentStateError("the outcome of this execution has already been reported")
            self._done = True
        if error is not None:
            self._call.failed(RuntimeError(error))
        else:
            self._call.succeeded(result)


class Execution:
    """Handle returned by `Governance.execution`."""

    def __init__(self, governance: Governance, context: ExecutionContext) -> None:
        self._governance, self.context, self.result = governance, context, None  # type: Governance, ExecutionContext, Optional[GovernedResult]

    @property
    def id(self) -> str:
        return self.context.execution_id

    def finish(self, output: Any) -> GovernedResult:
        if self.result is None:
            self.result = self._governance._finish_run(self.context, output, None)
        return self.result


def output_text(output: Any) -> Optional[str]:
    if isinstance(output, str):
        return output
    if isinstance(output, dict):
        for key in ("output", "content", "text", "answer", "result", "report"):
            if isinstance(output.get(key), str):
                return output[key]
        messages = output.get("messages")
        if isinstance(messages, list) and messages:
            return output_text(messages[-1])
    content = getattr(output, "content", None)
    return content if isinstance(content, str) else None


__all__ = ["Governance", "Permit", "ExecutionContext", "Execution", "ToolSpec", "current_execution", "propagate"]
