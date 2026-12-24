"""Consent lifecycle: requests, human resolution, scoped grants, single-use approvals, revocation."""
from __future__ import annotations

import hmac
import json
from typing import Any, List, Optional, Tuple

from .canonical import new_id, normalize_resource, now_iso
from .errors import ApprovalInvalid, AuthorizationError, ConsentStateError, IntegrityError, NotFoundError
from .models import (ApprovalDecision, ApprovalRequest, ConsentGrant, Decision, EventType, GovernanceEvent,
                     GovernanceRequest, GrantKind, Principal, RequestStatus)
from .policy import glob_match
from .redaction import Redactor
from .security import Keyring
from .storage import Storage


class ConsentEngine:
    """All mutations run in a write transaction together with the event that describes them."""

    def __init__(self, storage: Storage, keyring: Keyring, redactor: Redactor, request_ttl: float, approval_ttl: float) -> None:
        self.storage, self.keyring, self.redactor = storage, keyring, redactor
        self.request_ttl, self.approval_ttl = request_ttl, approval_ttl

    # -- storage with integrity
    def _save_grant(self, grant: ConsentGrant) -> None:
        body = grant.model_dump(mode="json")
        raw = json.dumps(body)
        self.storage.put_grant(body, raw, self.keyring.mac("grant", raw))

    def _read_grant(self, row: Tuple[str, str]) -> Optional[ConsentGrant]:
        raw, mac = row
        return ConsentGrant.model_validate_json(raw) if self.keyring.check("grant", raw, mac) else None

    def _event(self, type_: EventType, src: Any, **kw: Any) -> None:
        self.storage.append_event(GovernanceEvent(
            type=type_, module="consent", execution_id=getattr(src, "execution_id", None),
            trace_id=getattr(src, "trace_id", None), agent_id=src.agent_id, user_id=src.user_id,
            session_id=src.session_id, action=src.action,
            resource=getattr(src, "resource", None) or getattr(src, "resource_scope", None), **kw,
        ).model_dump(mode="json"))

    # -- requests
    def create_request(self, req: GovernanceRequest, decision: Decision, agent_name: Optional[str]) -> ApprovalRequest:
        binding = req.binding()
        with self.storage.transaction():
            for row in self.storage.list_requests(status="pending", binding=binding):
                if row["expires_at"] > now_iso():
                    return ApprovalRequest.model_validate(row)  # a retry joins the request already waiting
            approval = ApprovalRequest(
                id=new_id("apr"), execution_id=req.execution_id, trace_id=req.trace_id, agent_id=req.agent_id,
                agent_name=agent_name, user_id=req.user_id, session_id=req.session_id, tool=req.tool,
                action=req.action, resource=self.redactor.text(req.resource),
                resource_digest=self.keyring.mac("resource", req.resource), args_preview=req.args_preview, purpose=req.purpose,
                purpose_source=req.purpose_source, consequence=req.consequence, reversible=req.reversible,
                data_shared=req.data_shared, risk=decision.risk, reason=decision.reason,
                policy_version=decision.policy_version, binding=binding, created_at=now_iso(),
                expires_at=now_iso(self.request_ttl))
            self.storage.put_request(approval.model_dump(mode="json"))
            self._event(EventType.CONSENT_REQUESTED, approval, decision="ASK",
                        policy_version=decision.policy_version,
                        metadata={"request_id": approval.id, "risk": approval.risk.value})
            return approval

    def get_request(self, request_id: str) -> ApprovalRequest:
        row = self.storage.get_request(request_id)
        if not row:
            raise NotFoundError(f"no approval request {request_id}")
        request = ApprovalRequest.model_validate(row)
        if request.status is RequestStatus.PENDING and request.expires_at <= now_iso():
            self._close(request_id, RequestStatus.EXPIRED, EventType.CONSENT_EXPIRED, "system", "no answer in time")
            request = ApprovalRequest.model_validate(self.storage.get_request(request_id))
        return request

    def _close(self, request_id: str, status: RequestStatus, event: EventType, by: str, reason: str) -> None:
        with self.storage.transaction():
            request = ApprovalRequest.model_validate(self.storage.get_request(request_id))
            if request.status is not RequestStatus.PENDING:
                return
            request = request.model_copy(update={"status": status, "resolved_at": now_iso(), "resolved_by": by,
                                                 "resolution_reason": reason})
            self.storage.put_request(request.model_dump(mode="json"))
            self._event(event, request, outcome=status.value, metadata={"request_id": request_id, "by": by})

    def cancel(self, request_id: str, reason: str) -> None:
        self._close(request_id, RequestStatus.CANCELLED, EventType.CONSENT_EXPIRED, "system", reason)

    def sweep(self) -> None:
        for row in self.storage.list_requests(status="pending", limit=1000):
            if row["expires_at"] <= now_iso():
                self.get_request(row["id"])

    @staticmethod
    def _authorize(principal: Principal, user_id: Optional[str]) -> None:
        if principal.role != "admin" and (user_id is None or principal.id != user_id):
            raise AuthorizationError("only the affected user or an administrator can do this")

    def resolve(self, request_id: str, decision: ApprovalDecision,
                principal: Principal) -> Tuple[ApprovalRequest, Optional[ConsentGrant], Optional[str]]:
        """Returns the request, the grant and, for one-time approvals, the approval token."""
        self.get_request(request_id)  # applies expiry
        with self.storage.transaction():
            request = ApprovalRequest.model_validate(self.storage.get_request(request_id))
            self._authorize(principal, request.user_id)
            if request.status is not RequestStatus.PENDING:
                raise ConsentStateError(f"request {request_id} is already {request.status.value}")
            grant = None
            if decision.approved:
                kind = decision.scope
                if kind is GrantKind.DURATION and not decision.duration_seconds:
                    raise ConsentStateError("a duration approval needs duration_seconds")
                if kind is GrantKind.SESSION and not request.session_id:
                    raise ConsentStateError("this request has no session, so it cannot be approved for one")
                scope = normalize_resource(decision.resource_scope or request.resource)
                if kind is GrantKind.ONCE and scope != request.resource:
                    raise ConsentStateError("a one-time approval always covers exactly the requested resource")
                if kind is not GrantKind.ONCE and not (scope == request.resource or glob_match(scope, request.resource)):
                    raise ConsentStateError("resource_scope does not include the requested resource")
                ttl = self.approval_ttl if kind is GrantKind.ONCE else decision.duration_seconds
                grant = ConsentGrant(
                    kind=kind, user_id=request.user_id, agent_id=request.agent_id,
                    session_id=request.session_id if kind in (GrantKind.SESSION, GrantKind.ONCE) else None,
                    action=request.action, resource_scope=scope, resource_digest=request.resource_digest,
                    resource_match="exact" if scope == request.resource else "pattern", purpose=request.purpose,
                    permissions=[request.action], request_id=request.id,
                    binding=request.binding if kind is GrantKind.ONCE else None,
                    policy_version=request.policy_version, granted_by=principal.id,
                    expires_at=now_iso(ttl) if ttl else None)
                self._save_grant(grant)
            request = request.model_copy(update={
                "status": RequestStatus.APPROVED if grant else RequestStatus.DENIED, "resolved_at": now_iso(),
                "resolved_by": principal.id, "resolution_reason": decision.reason,
                "grant_id": grant.id if grant else None})
            self.storage.put_request(request.model_dump(mode="json"))
            self._event(EventType.CONSENT_APPROVED if grant else EventType.CONSENT_DENIED, request,
                        outcome=request.status.value, policy_version=request.policy_version,
                        metadata={"request_id": request.id, "by": principal.id,
                                  **({"grant_id": grant.id, "kind": grant.kind.value} if grant else {})})
        token = self.token_for(grant) if grant and grant.kind is GrantKind.ONCE else None
        return request, grant, token

    # -- grants
    def token_for(self, grant: ConsentGrant) -> str:
        return f"gosa_{grant.id}_{self.keyring.mac('approval-token', f'{grant.id}|{grant.binding}|{grant.expires_at}')}"

    def grants(self, **filters: Any) -> List[ConsentGrant]:
        return [g for g in map(self._read_grant, self.storage.grant_rows(**filters)) if g]

    def use_grant(self, req: GovernanceRequest, *, token: Optional[str] = None,
                  request_id: Optional[str] = None) -> Optional[ConsentGrant]:
        """Find consent for exactly this request and, if it is single-use, consume it.
        Must be called inside the gate transaction."""
        now, binding = now_iso(), req.binding()
        if token is not None:
            grant_id = "_".join(token.split("_")[1:3])
            found = [g for g in self.grants(id=grant_id) if hmac.compare_digest(self.token_for(g), token)]
            if not found:
                raise ApprovalInvalid("the approval token is not valid")
            if found[0].state(now) != "active":
                raise ApprovalInvalid(f"the approval has been {found[0].state(now)}")
            if found[0].binding != binding:
                raise ApprovalInvalid("the approval was given for a different action, resource, user or arguments")
            candidates = found
        else:
            candidates = self.grants(agent_id=req.agent_id, action=req.action, status="active")
        candidates.sort(key=lambda g: (g.kind is GrantKind.ONCE and g.request_id != request_id,
                                       g.kind is not GrantKind.ONCE))
        for grant in candidates:
            if (grant.state(now) != "active" or grant.agent_id != req.agent_id or grant.user_id != req.user_id
                    or grant.action != req.action):
                continue
            if grant.session_id is not None and grant.session_id != req.session_id:
                continue
            if grant.kind is GrantKind.ONCE:
                if grant.binding != binding:
                    continue
                self._save_grant(grant.model_copy(update={"status": "consumed", "consumed_at": now}))
                return grant
            if (glob_match(grant.resource_scope, req.resource) if grant.resource_match == "pattern"
                    else self.keyring.check("resource", req.resource, grant.resource_digest)):
                return grant
        return None

    def revoke(self, grant_id: str, principal: Principal) -> ConsentGrant:
        with self.storage.transaction():
            rows = self.storage.grant_rows(id=grant_id)
            if not rows:
                raise NotFoundError(f"no consent grant {grant_id}")
            grant = self._read_grant(rows[0])
            if grant is None:
                raise IntegrityError(f"grant {grant_id} fails its integrity check and is already ignored")
            self._authorize(principal, grant.user_id)
            if grant.status != "active":
                raise ConsentStateError(f"grant {grant_id} is already {grant.status}")
            grant = grant.model_copy(update={"status": "revoked", "revoked_at": now_iso(), "revoked_by": principal.id})
            self._save_grant(grant)
            self._event(EventType.CONSENT_REVOKED, grant, outcome="revoked",
                        metadata={"grant_id": grant_id, "by": principal.id})
        return grant

    def is_revoked(self, grant_id: str) -> bool:
        found = self.grants(id=grant_id)
        return not found or found[0].status == "revoked"
