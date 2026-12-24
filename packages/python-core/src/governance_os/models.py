"""Shared contracts. JSON Schemas in /schemas are generated from these models."""
from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .canonical import new_id, now_iso, optional_iso, sha256_hex, canonical_json


class Effect(str, Enum):
    ALLOW = "ALLOW"
    ASK = "ASK"
    DENY = "DENY"
    INDETERMINATE = "INDETERMINATE"


SEVERITY = {Effect.ALLOW: 0, Effect.ASK: 1, Effect.DENY: 2, Effect.INDETERMINATE: 3}


def stricter(a: Effect, b: Effect) -> Effect:
    return a if SEVERITY[a] >= SEVERITY[b] else b


class Risk(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


RISK_ORDER = [Risk.LOW, Risk.MEDIUM, Risk.HIGH, Risk.CRITICAL]


class Level(str, Enum):
    ORGANIZATION = "organization"
    USER = "user"
    AGENT = "agent"
    TOOL = "tool"
    SESSION = "session"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- policy -----------------------------------------------------------------

class TimeWindow(Strict):
    """Rule applies only inside this window. Start is inclusive, end exclusive; may cross midnight."""
    days: Optional[List[str]] = None
    start: str = "00:00"
    end: str = "24:00"
    timezone: str = "UTC"

    @field_validator("days")
    @classmethod
    def _days(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        names = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        if v is None:
            return v
        v = [d.lower()[:3] for d in v]
        if not v or any(d not in names for d in v):
            raise ValueError("days must be names such as mon, tue")
        return v

    @field_validator("start", "end")
    @classmethod
    def _clock(cls, v: str) -> str:
        import re
        if not re.match(r"^(?:[01]\d|2[0-3]):[0-5]\d$|^24:00$", v):
            raise ValueError("times must look like 09:30")
        return v

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        from zoneinfo import ZoneInfo
        try:
            ZoneInfo(v)
        except Exception:
            raise ValueError(f"unknown timezone {v!r}")
        return v


class PolicyRule(Strict):
    effect: str
    action: str = "*"
    resource: str = "*"
    user: Optional[str] = None
    agent: Optional[str] = None
    session: Optional[str] = None
    not_before: Optional[str] = None
    expires_at: Optional[str] = None
    time: Optional[TimeWindow] = None
    override: bool = False
    id: Optional[str] = None
    reason: Optional[str] = None

    @field_validator("effect")
    @classmethod
    def _effect(cls, v: str) -> str:
        v = v.lower()
        if v not in ("allow", "ask", "deny"):
            raise ValueError("effect must be allow, ask or deny")
        return v

    @field_validator("action", "resource")
    @classmethod
    def _nonempty(cls, v: str) -> str:
        if not v:
            raise ValueError("pattern must not be empty")
        return v

    @field_validator("not_before", "expires_at")
    @classmethod
    def _time(cls, v: Optional[str]) -> Optional[str]:
        return optional_iso(v)


class Policy(Strict):
    id: str = ""
    description: Optional[str] = None
    level: Level = Level.ORGANIZATION
    user: Optional[str] = None
    agent: Optional[str] = None
    session: Optional[str] = None
    default: Optional[str] = None
    permissions: Dict[str, Union[str, PolicyRule]] = Field(default_factory=dict)
    rules: List[PolicyRule] = Field(default_factory=list)
    require_approval_at: Optional[Risk] = None

    @model_validator(mode="before")
    @classmethod
    def _infer(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            if not data.get("level"):
                data["level"] = next((k for k in ("session", "agent", "user") if data.get(k)), "organization")
            if isinstance(data.get("require_approval_at"), str):
                data["require_approval_at"] = data["require_approval_at"].upper()
        return data

    @field_validator("default")
    @classmethod
    def _default(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.lower()
        if v not in ("allow", "ask", "deny"):
            raise ValueError("default must be allow, ask or deny")
        return v

    @model_validator(mode="after")
    def _check(self) -> "Policy":
        needs = {Level.USER: "user", Level.AGENT: "agent", Level.SESSION: "session"}.get(self.level)
        if needs and not getattr(self, needs):
            raise ValueError(f"a {self.level.value}-level policy needs a '{needs}'")
        for rule in self.compiled():
            if rule.override and self.level is not Level.ORGANIZATION:
                raise ValueError("override is only allowed in organization-level policies")
        if not self.id:
            target = self.session or self.agent or self.user or "default"
            self.id = f"{self.level.value}:{target}"
        return self

    def compiled(self) -> List[PolicyRule]:
        out = []
        for pattern, value in self.permissions.items():
            if isinstance(value, str):
                out.append(PolicyRule(effect=value, action=pattern, id=pattern))
            else:
                out.append(value.model_copy(update={"action": pattern, "id": value.id or pattern}))
        out.extend(r if r.id else r.model_copy(update={"id": f"rule[{i}]"}) for i, r in enumerate(self.rules))
        return out


# --- requests and decisions ---------------------------------------------------

class GovernanceRequest(BaseModel):
    """What is about to happen. Contains no raw arguments."""
    request_id: str = Field(default_factory=lambda: new_id("req"))
    execution_id: str = ""
    trace_id: str = ""
    agent_id: str = "default"
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    tool: str = ""
    action: str
    resource: str = "unspecified"
    args_preview: Any = None
    args_digest: str = ""
    resource_version: Optional[str] = None
    purpose: Optional[str] = None
    purpose_source: str = "agent"
    consequence: Optional[str] = None
    reversible: Optional[bool] = None
    data_shared: Optional[List[str]] = None
    context: Dict[str, Any] = Field(default_factory=dict)

    def binding(self) -> str:
        """Digest of everything a one-time approval is tied to."""
        return sha256_hex(canonical_json({
            "agent_id": self.agent_id, "user_id": self.user_id, "session_id": self.session_id,
            "action": self.action, "resource": self.resource, "args_digest": self.args_digest,
            "resource_version": self.resource_version}))


class Decision(BaseModel):
    effect: Effect
    reason: str
    risk: Risk = Risk.HIGH
    matched: List[str] = Field(default_factory=list)
    policy_version: Optional[str] = None
    grant_id: Optional[str] = None
    source: str = "policy"


class RequestStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class ApprovalRequest(BaseModel):
    """Shown to a human. `args_preview` is redacted."""
    id: str
    status: RequestStatus = RequestStatus.PENDING
    execution_id: str
    trace_id: str
    agent_id: str
    agent_name: Optional[str] = None
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    tool: str = ""
    action: str
    resource: str  # redacted for display; consent is matched on resource_digest
    resource_digest: str
    args_preview: Any = None
    purpose: Optional[str] = None
    purpose_source: str = "agent"
    consequence: Optional[str] = None
    reversible: Optional[bool] = None
    data_shared: Optional[List[str]] = None
    risk: Risk
    reason: str
    policy_version: Optional[str] = None
    binding: str
    created_at: str
    expires_at: str
    resolved_at: Optional[str] = None
    resolved_by: Optional[str] = None
    resolution_reason: Optional[str] = None
    grant_id: Optional[str] = None


class GrantKind(str, Enum):
    ONCE = "once"
    SESSION = "session"
    DURATION = "duration"
    PERSISTENT = "persistent"


class ConsentGrant(BaseModel):
    id: str = Field(default_factory=lambda: new_id("grant"))
    kind: GrantKind
    status: str = "active"  # active | consumed | revoked
    user_id: Optional[str] = None
    agent_id: str
    session_id: Optional[str] = None
    action: str
    resource_scope: str
    resource_digest: str = ""
    resource_match: str = "exact"  # exact | pattern. Only a human choosing a scope produces a pattern.
    purpose: Optional[str] = None
    permissions: List[str] = Field(default_factory=list)
    request_id: Optional[str] = None
    binding: Optional[str] = None
    policy_version: Optional[str] = None
    granted_by: str
    granted_at: str = Field(default_factory=now_iso)
    expires_at: Optional[str] = None
    revoked_at: Optional[str] = None
    revoked_by: Optional[str] = None
    consumed_at: Optional[str] = None

    def state(self, now: Optional[str] = None) -> str:
        if self.status == "active" and self.expires_at and self.expires_at <= (now or now_iso()):
            return "expired"
        return self.status


class ApprovalDecision(BaseModel):
    """Returned by an approval handler."""
    approved: bool
    scope: GrantKind = GrantKind.ONCE
    duration_seconds: Optional[int] = Field(default=None, gt=0)
    resource_scope: Optional[str] = None
    reason: Optional[str] = None

    @classmethod
    def approve(cls, scope: str = "once", **kw: Any) -> "ApprovalDecision":
        return cls(approved=True, scope=GrantKind(scope), **kw)

    @classmethod
    def deny(cls, reason: Optional[str] = None) -> "ApprovalDecision":
        return cls(approved=False, reason=reason)


class Principal(BaseModel):
    """Who is resolving or administering. `user` may act only on their own requests and grants."""
    id: str
    role: str = "user"  # user | admin

    @field_validator("role")
    @classmethod
    def _role(cls, v: str) -> str:
        if v not in ("user", "admin"):
            raise ValueError("role must be user or admin")
        return v


# --- events -------------------------------------------------------------------

class EventType(str, Enum):
    AGENT_STARTED = "AGENT_STARTED"
    AGENT_FINISHED = "AGENT_FINISHED"
    AGENT_FAILED = "AGENT_FAILED"
    TOOL_REQUESTED = "TOOL_REQUESTED"
    POLICY_EVALUATED = "POLICY_EVALUATED"
    POLICY_CHANGED = "POLICY_CHANGED"
    CONSENT_REQUESTED = "CONSENT_REQUESTED"
    CONSENT_APPROVED = "CONSENT_APPROVED"
    CONSENT_DENIED = "CONSENT_DENIED"
    CONSENT_EXPIRED = "CONSENT_EXPIRED"
    CONSENT_REVOKED = "CONSENT_REVOKED"
    ACTION_ALLOWED = "ACTION_ALLOWED"
    ACTION_BLOCKED = "ACTION_BLOCKED"
    ACTION_EXECUTED = "ACTION_EXECUTED"
    ACTION_FAILED = "ACTION_FAILED"
    SOURCE_RETRIEVED = "SOURCE_RETRIEVED"
    CLAIM_EXTRACTED = "CLAIM_EXTRACTED"
    CLAIM_VERIFIED = "CLAIM_VERIFIED"
    EVIDENCE_GENERATED = "EVIDENCE_GENERATED"
    EVIDENCE_FAILED = "EVIDENCE_FAILED"
    RECEIPT_CREATED = "RECEIPT_CREATED"
    RECEIPT_FAILED = "RECEIPT_FAILED"
    PLUGIN_ERROR = "PLUGIN_ERROR"
    PLUGIN_EVENT = "PLUGIN_EVENT"


class GovernanceEvent(BaseModel):
    id: str = Field(default_factory=lambda: new_id("evt"))
    type: EventType
    timestamp: str = Field(default_factory=now_iso)
    execution_id: Optional[str] = None
    trace_id: Optional[str] = None
    parent_id: Optional[str] = None
    agent_id: Optional[str] = None
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    module: str = "core"
    action: Optional[str] = None
    resource: Optional[str] = None
    decision: Optional[str] = None
    policy_version: Optional[str] = None
    outcome: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


# --- proof --------------------------------------------------------------------

class SourceType(str, Enum):
    SEARCH_RESULT = "search_result"
    WEB_PAGE = "web_page"
    DOCUMENT = "document"
    DATABASE = "database"
    API_RESPONSE = "api_response"
    TOOL_RESULT = "tool_result"
    MCP_RESPONSE = "mcp_response"
    AGENT_OUTPUT = "agent_output"


class Observation(str, Enum):
    DIRECT = "direct_observation"
    TOOL_OUTPUT = "tool_output"
    MODEL_INTERPRETATION = "model_interpretation"
    INFERENCE = "inference"
    EXTERNALLY_VERIFIED = "externally_verified"


class EvidenceItem(BaseModel):
    id: str = Field(default_factory=lambda: new_id("evd"))
    execution_id: Optional[str] = None
    agent_id: Optional[str] = None
    user_id: Optional[str] = None
    source_type: SourceType
    source_id: str
    source_url: Optional[str] = None
    title: Optional[str] = None
    retrieved_at: str = Field(default_factory=now_iso)
    content_hash: str
    content_length: int = 0
    excerpt: Optional[str] = None
    excerpt_truncated: bool = False
    completeness: str = "full"  # full | snippet | partial
    observation: Observation = Observation.TOOL_OUTPUT
    captured_by: str = "runtime"  # runtime | application | agent | plugin:<id>
    retrieval_method: str = ""
    provenance: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ClaimStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    CONTRADICTED = "CONTRADICTED"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    UNVERIFIABLE = "UNVERIFIABLE"
    NOT_CHECKED = "NOT_CHECKED"


class Excerpt(BaseModel):
    evidence_id: str
    text: str


class Assessment(BaseModel):
    """Three separate questions; none of them is a probability that the claim is true."""
    relevance: float = 0.0
    evidence_quality: str = "none"  # none | asserted | snippet | full_source
    method_strength: str = "none"  # none | weak | moderate | strong


class Claim(BaseModel):
    claim_id: str = Field(default_factory=lambda: new_id("claim"))
    text: str
    assessable: bool = True
    citations: List[str] = Field(default_factory=list)
    status: ClaimStatus = ClaimStatus.NOT_CHECKED
    evidence_ids: List[str] = Field(default_factory=list)
    supporting: List[Excerpt] = Field(default_factory=list)
    contradicting: List[Excerpt] = Field(default_factory=list)
    conflict: bool = False
    method: Optional[str] = None
    verified_at: Optional[str] = None
    assessment: Assessment = Field(default_factory=Assessment)
    explanation: str = ""
    limitations: List[str] = Field(default_factory=list)


class CitationCheck(BaseModel):
    url: str
    valid_syntax: bool
    domain: Optional[str] = None
    retrieved_in_execution: bool = False
    evidence_id: Optional[str] = None
    network_checked: bool = False
    accessible: Optional[bool] = None
    http_status: Optional[int] = None
    redirects: List[str] = Field(default_factory=list)
    final_url: Optional[str] = None
    checked_at: Optional[str] = None
    content_matches_evidence: Optional[bool] = None
    relevance: Optional[float] = None
    issue: Optional[str] = None


class ActionRecord(BaseModel):
    event_id: str
    tool: str
    action: str
    resource: str
    decision: Optional[str] = None
    outcome: str
    at: str


class ReceiptSummary(BaseModel):
    total_claims: int = 0
    supported: int = 0
    partially_supported: int = 0
    contradicted: int = 0
    unverified: int = 0


class ReceiptIntegrity(BaseModel):
    algorithm: str = "SHA-256"
    canonicalization: str = "RFC8785"
    receipt_hash: str = ""
    signature_algorithm: Optional[str] = None
    key_id: Optional[str] = None
    signature: Optional[str] = None


class EvidenceReceipt(BaseModel):
    schema_version: str = "1.0"
    receipt_id: str = Field(default_factory=lambda: new_id("receipt"))
    execution_id: str
    agent_id: str
    user_id: Optional[str] = None
    generated_at: str = Field(default_factory=now_iso)
    execution_status: str = "completed"
    output_hash: Optional[str] = None
    extraction_method: str = ""
    claims: List[Claim] = Field(default_factory=list)
    sources: List[EvidenceItem] = Field(default_factory=list)
    citations: List[CitationCheck] = Field(default_factory=list)
    actions: List[ActionRecord] = Field(default_factory=list)
    provenance: Dict[str, List[Dict[str, Any]]] = Field(default_factory=lambda: {"nodes": [], "edges": []})
    summary: ReceiptSummary = Field(default_factory=ReceiptSummary)
    limitations: List[str] = Field(default_factory=list)
    integrity: ReceiptIntegrity = Field(default_factory=ReceiptIntegrity)


class Coverage(BaseModel):
    """What is and is not inside the governance boundary."""
    protected: List[str] = Field(default_factory=list)
    unprotected: List[str] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)


class GovernedResult(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    output: Any = None
    execution_id: str
    audit_id: str
    status: str = "completed"
    evidence: List[EvidenceItem] = Field(default_factory=list)
    receipt: Optional[EvidenceReceipt] = None
    actions: List[ActionRecord] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    coverage: Optional[Coverage] = None
    modules: List[str] = Field(default_factory=list)
