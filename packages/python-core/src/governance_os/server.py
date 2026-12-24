"""Optional local HTTP API and dashboard. Core enforcement never depends on it."""
from __future__ import annotations

import base64
import hashlib
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import API_VERSION, __version__
from .canonical import DEFAULTS, now_iso
from .errors import (AuthorizationError, ConfigurationError, ConsentRequired, ConsentStateError, GovernanceBlocked,
                     GovernanceError, NotFoundError, StorageError)
from .models import ApprovalDecision, ApprovalRequest, Principal
from .proof.receipts import render_text, verify_receipt
from .runtime import Governance, Permit

STATIC = Path(__file__).parent / "dashboard_static"
COOKIE = "gos_session"
MAX_BODY = 1_000_000
PERMIT_TTL = 3600


class Login(BaseModel):
    token: str


class TokenBody(BaseModel):
    role: str
    user_id: Optional[str] = None
    agent_id: Optional[str] = None
    ttl_seconds: int = Field(default=3600, gt=0, le=86400 * 30)


class EnabledBody(BaseModel):
    enabled: bool


class EvaluateBody(BaseModel):
    action: str = Field(min_length=1, max_length=200)
    resource: str = Field(default="unspecified", max_length=4000)
    agent_id: Optional[str] = None
    user_id: Optional[str] = None
    session_id: Optional[str] = None


class AuthorizeBody(EvaluateBody):
    args: Dict[str, Any] = Field(default_factory=dict)
    tool: Optional[str] = None
    purpose: Optional[str] = Field(default=None, max_length=2000)
    approval_token: Optional[str] = None


class CompleteBody(BaseModel):
    result: Any = None
    error: Optional[str] = Field(default=None, max_length=2000)


def _script_hashes(html: str) -> List[str]:
    return ["'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'"
            for s in re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S)]


def create_app(governance: Governance, *, allowed_hosts: Iterable[str] = (), allowed_origins: Iterable[str] = ()) -> FastAPI:
    gov = governance
    app = FastAPI(title="Governance OS", version=__version__, docs_url=None, redoc_url=None, openapi_url="/v1/openapi.json")
    hosts = {"localhost", "127.0.0.1", "[::1]", *allowed_hosts}
    permits: Dict[str, Tuple[float, str, Permit]] = {}
    permits_lock = threading.Lock()

    if allowed_origins:  # for embedding the consent UI on another origin; bearer tokens only, never cookies
        from fastapi.middleware.cors import CORSMiddleware
        app.add_middleware(CORSMiddleware, allow_origins=list(allowed_origins), allow_credentials=False,
                           allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])

    @app.middleware("http")
    async def protect_transport(request: Request, call_next: Any) -> Response:
        host = re.sub(r":\d+$", "", request.headers.get("host", ""))
        if host not in hosts:  # stops DNS rebinding
            return JSONResponse({"code": "bad_host", "message": "unrecognised Host header"}, 421)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            length = request.headers.get("content-length")
            if length is None and "transfer-encoding" in request.headers:
                return JSONResponse({"code": "length_required", "message": "Content-Length is required"}, 411)
            if length and (not length.isdigit() or int(length) > MAX_BODY):
                return JSONResponse({"code": "too_large", "message": "request body is too large"}, 413)
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(GovernanceError)
    async def on_error(_: Request, exc: GovernanceError) -> JSONResponse:
        status = (401 if isinstance(exc, AuthorizationError) and "token" in exc.message else 403 if isinstance(exc, AuthorizationError)
                  else 404 if isinstance(exc, NotFoundError) else 409 if isinstance(exc, ConsentStateError)
                  else 403 if isinstance(exc, GovernanceBlocked) else 422 if isinstance(exc, ConfigurationError)
                  else 503 if isinstance(exc, StorageError) else 500)
        return JSONResponse(exc.to_dict(), status)

    # -- authentication
    def csrf_for(token: str) -> str:
        return gov.keyring.mac("csrf", token)

    def identity(request: Request) -> Dict[str, Any]:
        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer "):
            return gov.keyring.read_token(header[7:].strip())
        token = request.cookies.get(COOKIE)
        if not token:
            raise HTTPException(401, "sign in with a token")
        claims = gov.keyring.read_token(token)
        if request.method not in ("GET", "HEAD") and not gov.keyring.check("csrf", token, request.headers.get("x-csrf-token")):
            raise HTTPException(403, "missing or invalid CSRF token")
        return claims

    def needs(*roles: str) -> Any:
        def check(who: Dict[str, Any] = Depends(identity)) -> Dict[str, Any]:
            if who["role"] not in roles:
                raise HTTPException(403, "this token does not allow that")
            return who
        return Depends(check)
    admin, human, agent = needs("admin"), needs("admin", "approver"), needs("admin", "agent")

    def scope(who: Dict[str, Any]) -> Optional[str]:
        return None if who["role"] == "admin" else who["user_id"]

    def principal(who: Dict[str, Any]) -> Principal:
        return Principal(id=who.get("user_id") or "admin", role="admin" if who["role"] == "admin" else "user")

    @app.get("/v1/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "api_version": API_VERSION, "version": __version__}

    @app.post("/v1/session")
    def login(body: Login, response: Response) -> Dict[str, Any]:
        claims = gov.keyring.read_token(body.token)
        if claims["role"] == "agent":
            raise HTTPException(403, "agent tokens cannot open the dashboard")
        response.set_cookie(COOKIE, body.token, httponly=True, samesite="strict", max_age=max(0, claims["exp"] - int(time.time())))
        return {"csrf": csrf_for(body.token), "role": claims["role"], "user_id": claims["user_id"]}

    @app.get("/v1/session")
    def session(request: Request, who: Dict[str, Any] = human) -> Dict[str, Any]:
        token = request.cookies.get(COOKIE)
        return {"csrf": csrf_for(token) if token else None, "role": who["role"], "user_id": who["user_id"]}

    @app.delete("/v1/session")
    def logout(response: Response, who: Dict[str, Any] = human) -> Dict[str, bool]:
        response.delete_cookie(COOKIE)
        return {"ok": True}

    # -- reading
    @app.get("/v1/overview")
    def overview(who: Dict[str, Any] = human) -> Dict[str, Any]:
        user = scope(who)
        gov.consent.sweep()
        counts = gov.storage.event_counts(user)
        receipts = gov.storage.list_receipts(user_id=user, limit=1000)
        return {"agents": len(gov.storage.list_docs("agents")) if user is None else None,
                "pending": len(gov.storage.list_requests(status="pending", user_id=user, limit=1000)),
                "allowed": counts.get("ACTION_ALLOWED", 0), "blocked": counts.get("ACTION_BLOCKED", 0),
                "executed": counts.get("ACTION_EXECUTED", 0), "failed": counts.get("ACTION_FAILED", 0),
                "receipts": counts.get("RECEIPT_CREATED", 0),
                "claims": {k: sum(r["summary"][k] for r in receipts) for k in
                           ("total_claims", "supported", "partially_supported", "contradicted", "unverified")},
                "claims_window": len(receipts), "plugin_errors": counts.get("PLUGIN_ERROR", 0),
                "active_grants": sum(g.state() == "active" for g in gov.consent.grants(user_id=user)), "at": now_iso()}

    @app.get("/v1/agents")
    def agents(_: Dict[str, Any] = admin) -> List[Dict[str, Any]]:
        return gov.storage.list_docs("agents")

    @app.get("/v1/executions")
    def executions(limit: int = 50, who: Dict[str, Any] = human) -> List[Dict[str, Any]]:
        return gov.storage.list_executions(user_id=scope(who), limit=max(1, min(limit, 500)))

    @app.get("/v1/executions/{execution_id}")
    def execution(execution_id: str, who: Dict[str, Any] = human) -> Dict[str, Any]:
        rows = gov.storage.list_executions(id=execution_id, user_id=scope(who))
        if not rows:
            raise NotFoundError(f"no execution {execution_id}")
        return {"execution": rows[0], "events": gov.get_audit(execution_id, user_id=scope(who)),
                "receipts": [r["receipt_id"] for r in gov.storage.list_receipts(execution_id=execution_id, user_id=scope(who))]}

    @app.get("/v1/events")
    def events(limit: int = 100, type: Optional[str] = None, who: Dict[str, Any] = human) -> List[Dict[str, Any]]:
        return gov.storage.list_events(user_id=scope(who), types=[type] if type else None, limit=max(1, min(limit, 1000)), newest=True)

    @app.get("/v1/requests")
    def requests(status: Optional[str] = None, limit: int = 100, who: Dict[str, Any] = human) -> List[Dict[str, Any]]:
        gov.consent.sweep()
        return gov.storage.list_requests(status=status, user_id=scope(who), limit=max(1, min(limit, 500)))

    @app.get("/v1/requests/{request_id}")
    def get_request(request_id: str, who: Dict[str, Any] = human) -> ApprovalRequest:
        request = gov.consent.get_request(request_id)
        if scope(who) is not None and request.user_id != scope(who):
            raise NotFoundError(f"no approval request {request_id}")
        return request

    @app.get("/v1/grants")
    def grants(who: Dict[str, Any] = human) -> List[Dict[str, Any]]:
        return [{**g.model_dump(mode="json"), "state": g.state()} for g in gov.consent.grants(user_id=scope(who))]

    @app.get("/v1/receipts")
    def receipts(limit: int = 50, who: Dict[str, Any] = human) -> List[Dict[str, Any]]:
        rows = gov.storage.list_receipts(user_id=scope(who), limit=max(1, min(limit, 500)))
        keep = ("receipt_id", "execution_id", "agent_id", "user_id", "generated_at", "execution_status", "summary")
        return [{**{k: r[k] for k in keep}, "sources": len(r["sources"]),
                 "citation_issues": sum(bool(c["issue"]) for c in r["citations"])} for r in rows]

    def load_receipt(receipt_id: str, who: Dict[str, Any]) -> Any:
        return gov.get_receipt(receipt_id, user_id=scope(who))

    @app.get("/v1/receipts/{receipt_id}")
    def receipt(receipt_id: str, who: Dict[str, Any] = human) -> Dict[str, Any]:
        found = load_receipt(receipt_id, who)
        key = gov.keyring.public_key()[1] if found.integrity.signature else None
        return {"receipt": found.model_dump(mode="json"), "verification": verify_receipt(found, key)}

    @app.get("/v1/receipts/{receipt_id}/text", response_class=PlainTextResponse)
    def receipt_text(receipt_id: str, who: Dict[str, Any] = human) -> str:
        return render_text(load_receipt(receipt_id, who))

    @app.get("/v1/audit/verify")
    def audit_verify(_: Dict[str, Any] = admin) -> Dict[str, Any]:
        return gov.verify_audit()

    @app.get("/v1/audit/export")
    def audit_export(who: Dict[str, Any] = human) -> Response:
        return Response(gov.export_audit(user_id=scope(who)), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="audit.json"'})

    @app.get("/v1/risk")
    def risk(_: Dict[str, Any] = admin) -> Dict[str, Any]:
        return {"rules": DEFAULTS["risk"], "default": DEFAULTS["risk_default"]}

    @app.get("/v1/signing-key")
    def signing_key(_: Dict[str, Any] = human) -> Dict[str, Any]:
        key_id, public = gov.keyring.public_key()
        return {"algorithm": "Ed25519", "key_id": key_id, "public_key": public}

    # -- consent
    @app.post("/v1/requests/{request_id}/resolve")
    def resolve(request_id: str, body: ApprovalDecision, who: Dict[str, Any] = human) -> Dict[str, Any]:
        request, grant, _token = gov.resolve_consent(request_id, body, principal=principal(who))
        return {"request": request.model_dump(mode="json"), "grant": grant.model_dump(mode="json") if grant else None}

    @app.post("/v1/grants/{grant_id}/revoke")
    def revoke(grant_id: str, who: Dict[str, Any] = human) -> Dict[str, Any]:
        return gov.revoke_consent(grant_id, principal=principal(who)).model_dump(mode="json")

    # -- administration
    @app.get("/v1/policies")
    def policies(_: Dict[str, Any] = admin) -> Dict[str, Any]:
        declared: Dict[str, Any] = {}
        for a in gov.storage.list_docs("agents"):
            for p in a.get("code_policies") or []:
                declared.setdefault(p["id"], {"source": "code", "version": None, "policy": p, "agent_id": a["id"]})
        problem = None
        try:
            gov.policy.load()
        except GovernanceError as exc:
            problem = exc.message
        return {"policies": [*(p for p in gov.list_policies() if p["source"] == "stored"), *declared.values()], "problem": problem}

    @app.put("/v1/policies")
    def put_policy(body: Dict[str, Any], who: Dict[str, Any] = admin) -> Dict[str, Any]:
        return {"version": gov.set_policy(body, actor=principal(who).id)}

    @app.delete("/v1/policies/{policy_id:path}")
    def delete_policy(policy_id: str, who: Dict[str, Any] = admin) -> Dict[str, bool]:
        gov.delete_policy(policy_id, actor=principal(who).id)
        return {"ok": True}

    @app.get("/v1/plugins")
    def plugins(_: Dict[str, Any] = admin) -> List[Dict[str, Any]]:
        return [{**p, "enabled": gov.plugin_enabled(p["id"])} for p in gov.storage.list_docs("plugins")]

    @app.post("/v1/plugins/{plugin_id}/enabled")
    def plugin_enabled(plugin_id: str, body: EnabledBody, who: Dict[str, Any] = admin) -> Dict[str, bool]:
        gov.set_plugin_enabled(plugin_id, body.enabled, actor=principal(who).id)
        return {"enabled": body.enabled}

    @app.post("/v1/tokens")
    def tokens(body: TokenBody, _: Dict[str, Any] = admin) -> Dict[str, str]:
        return {"token": gov.keyring.issue_token(**body.model_dump())}

    # -- external agents
    def agent_identity(body: EvaluateBody, who: Dict[str, Any]) -> Dict[str, Any]:
        """A token's identity always wins over what the request body claims."""
        return {"agent_id": who.get("agent_id") or body.agent_id or "default",
                "user_id": who.get("user_id") or body.user_id, "session_id": body.session_id}

    @app.post("/v1/evaluate")
    def evaluate(body: EvaluateBody, who: Dict[str, Any] = agent) -> Dict[str, Any]:
        return gov.evaluate(body.action, body.resource, **agent_identity(body, who)).model_dump(mode="json")

    @app.post("/v1/authorize")
    def authorize(body: AuthorizeBody, who: Dict[str, Any] = agent) -> Any:
        with permits_lock:
            for key in [k for k, v in permits.items() if v[0] < time.monotonic()]:
                del permits[key]
        ids = agent_identity(body, who)
        try:
            permit = gov.authorize(body.action, body.resource, body.args, tool=body.tool, purpose=body.purpose,
                                   approval_token=body.approval_token, **ids)
        except ConsentRequired as exc:
            return JSONResponse({"decision": "ASK", "request_id": exc.request_id, "message": exc.message}, 202)
        except GovernanceBlocked as exc:
            return JSONResponse({"decision": "DENY", **exc.to_dict()}, 403)
        with permits_lock:
            permits[permit.execution_id] = (time.monotonic() + PERMIT_TTL, ids["agent_id"], permit)
        return {"decision": "ALLOW", "execution_id": permit.execution_id}

    @app.post("/v1/executions/{execution_id}/complete")
    def complete(execution_id: str, body: CompleteBody, who: Dict[str, Any] = agent) -> Dict[str, bool]:
        with permits_lock:
            entry = permits.get(execution_id)
            if not entry or (who["role"] == "agent" and entry[1] != who["agent_id"]):
                raise NotFoundError(f"no open execution {execution_id}")
            del permits[execution_id]
        entry[2].complete(result=body.result, error=body.error)
        return {"ok": True}

    # -- dashboard
    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def static(path: str) -> Response:
        if path.startswith("v1/"):
            raise HTTPException(404)
        path, root = path.rstrip("/"), STATIC.resolve()
        for candidate in (root / path, root / f"{path}.html", root / path / "index.html"):
            candidate = candidate.resolve()
            if candidate.is_file() and root in candidate.parents:
                if candidate.suffix != ".html":
                    return FileResponse(candidate)
                html = candidate.read_text("utf-8")
                csp = (f"default-src 'self'; script-src 'self' {' '.join(dict.fromkeys(_script_hashes(html)))}; "
                       "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; "
                       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
                return HTMLResponse(html, headers={"Content-Security-Policy": csp})
        if not root.exists():
            return PlainTextResponse("The dashboard was not included in this build. The API is at /v1.", 404)
        raise HTTPException(404)

    return app
