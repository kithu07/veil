"""Deterministic policy evaluation. No I/O in `evaluate`; the same inputs always give the same result."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from pydantic import ValidationError

from .canonical import DEFAULTS, canonical_json, now_iso, parse_time, sha256_hex
from .errors import GovernanceError, PolicyValidationError
from .models import (RISK_ORDER, SEVERITY, Decision, Effect, GovernanceRequest, Level, Policy, PolicyRule, Risk,
                     stricter)
from .security import Keyring
from .storage import Storage

LEVELS = [Level.ORGANIZATION, Level.USER, Level.AGENT, Level.TOOL, Level.SESSION]
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


@lru_cache(maxsize=4096)
def _pattern(glob: str) -> "re.Pattern[str]":
    return re.compile(".*".join(re.escape(p) for p in glob.split("*")), re.DOTALL)


def glob_match(glob: str, value: str) -> bool:
    """`*` matches any run of characters, including '/' and '.'. Everything else is literal."""
    return glob == "*" or _pattern(glob).fullmatch(value) is not None


def _identity(pattern: Optional[str], value: Optional[str]) -> bool:
    return pattern is None or (value is not None and glob_match(pattern, value))


def _in_window(rule: PolicyRule, now: datetime) -> bool:
    if rule.not_before and now < parse_time(rule.not_before):
        return False
    if rule.expires_at and now >= parse_time(rule.expires_at):
        return False
    if rule.time:
        from zoneinfo import ZoneInfo
        local = now.astimezone(ZoneInfo(rule.time.timezone))
        clock = local.strftime("%H:%M")
        start, end = rule.time.start, rule.time.end
        day = local.weekday()
        if start <= end:
            inside = start <= clock < end
        else:  # crosses midnight; the early-morning part belongs to the day the window opened
            inside = clock >= start or clock < end
            if clock < end:
                day = (day - 1) % 7
        if not inside or (rule.time.days is not None and DAYS[day] not in rule.time.days):
            return False
    return True


def _specificity(rule: PolicyRule) -> Tuple[int, ...]:
    return ("*" not in rule.action, len(rule.action.replace("*", "")),
            "*" not in rule.resource, len(rule.resource.replace("*", "")),
            sum(x is not None for x in (rule.user, rule.agent, rule.session)))


def evaluate(policies: Iterable[Policy], req: GovernanceRequest,
             now: Optional[datetime] = None) -> Tuple[Effect, str, List[str], Optional[Risk]]:
    """Returns effect, reason, matched rule ids and the strictest risk threshold that applies.

    Precedence is specified in docs/architecture/architecture.md.
    """
    now = now or datetime.now(timezone.utc)
    applicable = [p for p in policies if _identity(p.user, req.user_id) and _identity(p.agent, req.agent_id)
                  and _identity(p.session, req.session_id)]
    threshold = min((p.require_approval_at for p in applicable if p.require_approval_at),
                    key=RISK_ORDER.index, default=None)
    matches: List[Tuple[Policy, PolicyRule]] = [
        (p, r) for p in applicable for r in p.compiled()
        if glob_match(r.action, req.action) and glob_match(r.resource, req.resource)
        and _identity(r.user, req.user_id) and _identity(r.agent, req.agent_id)
        and _identity(r.session, req.session_id) and _in_window(r, now)]

    def describe(p: Policy, r: PolicyRule) -> str:
        return r.reason or f"{r.effect} by rule '{r.id}' in policy '{p.id}'"

    def result(effect: str, p: Policy, r: PolicyRule) -> Tuple[Effect, str, List[str], Optional[Risk]]:
        return Effect(effect.upper()), describe(p, r), [f"{p.id}#{r.id}"], threshold

    matches.sort(key=lambda m: (m[0].id, m[1].id or ""))
    for p, r in matches:
        if p.level is Level.ORGANIZATION and r.effect == "deny":
            return result("deny", p, r)
    overrides = [m for m in matches if m[1].override]
    if overrides:
        p, r = max(overrides, key=lambda m: (_specificity(m[1]), m[1].effect == "ask"))
        return result(r.effect, p, r)
    for p, r in matches:
        if r.effect == "deny":
            return result("deny", p, r)
    winners = []
    for level in LEVELS:
        group = [m for m in matches if m[0].level is level]
        if group:
            winners.append(max(group, key=lambda m: (_specificity(m[1]), m[1].effect == "ask")))
    if winners:
        p, r = next((m for m in winners if m[1].effect == "ask"), winners[0])
        effect, reason, _, _ = result(r.effect, p, r)
        return effect, reason, [f"{a.id}#{b.id}" for a, b in winners], threshold
    defaults = [p for p in applicable if p.default]
    if defaults:
        p = max(defaults, key=lambda p: SEVERITY[Effect(p.default.upper())])  # type: ignore[union-attr]
        return Effect(p.default.upper()), f"no rule matches; default of policy '{p.id}'", [f"{p.id}#default"], threshold  # type: ignore[union-attr]
    return Effect.ASK, "no policy covers this action, so it needs approval", [], threshold


class RiskEngine:
    """Classifies operations. A score can only ever add a requirement for approval."""

    def __init__(self, rules: Iterable[Dict[str, str]] = (), default: Optional[str] = None) -> None:
        self._rules = [(r["pattern"], Risk(r["level"].upper())) for r in [*rules, *DEFAULTS["risk"]]]
        self._default = Risk((default or DEFAULTS["risk_default"]).upper())

    def assess(self, req: GovernanceRequest) -> Risk:
        name = req.action.lower()
        level = next((lvl for pattern, lvl in self._rules if glob_match(pattern, name)), self._default)
        # Irreversible or broad operations are at least HIGH, whatever they are called.
        if (req.reversible is False or (req.context.get("item_count") or 0) > 100) \
                and RISK_ORDER.index(level) < RISK_ORDER.index(Risk.HIGH):
            level = Risk.HIGH
        return level


def parse_policy(value: Union[Policy, Dict[str, Any]]) -> Policy:
    if isinstance(value, Policy):
        return value
    try:
        return Policy.model_validate(value)
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'policy'}: {e['msg']}" for e in exc.errors())
        raise PolicyValidationError(f"invalid policy: {problems}") from exc


class PolicyEngine:
    def __init__(self, storage: Storage, keyring: Keyring, code_policies: Iterable[Policy], risk: RiskEngine) -> None:
        self.storage, self.keyring, self.risk = storage, keyring, risk
        self.code_policies = list(code_policies)
        self._cache: Tuple[Any, List[Policy], str] = (None, [], "")

    def _set_digest(self, rows: List[Tuple[str, str, int]]) -> str:
        return canonical_json([[i, sha256_hex(b), v] for i, b, v in rows])

    def add_code_policy(self, policy: Policy) -> None:
        if policy not in self.code_policies:
            self.code_policies = [*self.code_policies, policy]
            self._cache = (None, [], "")

    def seal(self) -> None:
        self.storage.set_meta("policy_set_mac", self.keyring.mac("policy-set", self._set_digest(self.storage.policy_rows())))

    def load(self) -> Tuple[List[Policy], str]:
        rows = self.storage.policy_rows()
        mac = self.storage.get_meta("policy_set_mac")
        key = (tuple(tuple(r) for r in rows), mac)
        if self._cache[0] == key:
            return self._cache[1], self._cache[2]
        if (rows or mac) and not self.keyring.check("policy-set", self._set_digest(rows), mac):
            raise GovernanceError("stored policies fail their integrity check (edited outside the SDK, or the key "
                                  "file does not belong to this database)")
        stored = [Policy.model_validate(json.loads(b)) for _, b, _ in rows]
        policies = [*self.code_policies, *stored]
        version = sha256_hex(canonical_json([p.model_dump(mode="json") for p in policies]))[:12]
        self._cache = (key, policies, version)
        return policies, version

    def evaluate(self, req: GovernanceRequest, tool_policy: Optional[Policy] = None) -> Decision:
        risk = Risk.CRITICAL
        try:
            risk = self.risk.assess(req)
            policies, version = self.load()
            effect, reason, matched, threshold = evaluate([*policies, tool_policy] if tool_policy else policies, req)
        except Exception as exc:
            return Decision(effect=Effect.INDETERMINATE, risk=risk,
                            reason=f"policy could not be evaluated: {getattr(exc, 'message', type(exc).__name__)}")
        if effect is Effect.ALLOW and threshold and RISK_ORDER.index(risk) >= RISK_ORDER.index(threshold):
            effect, reason = Effect.ASK, f"{risk.value} risk actions need approval ({reason})"
        return Decision(effect=effect, reason=reason, risk=risk, matched=matched, policy_version=version)

    def put(self, policy: Policy, actor: str) -> int:
        with self.storage.transaction():
            self._cache = (None, [], "")
            self.load()  # refuse to re-seal a set that has been tampered with
            old = {i: v for i, _, v in self.storage.policy_rows()}
            version = old.get(policy.id, 0) + 1
            self.storage.put_policy(policy.id, canonical_json(policy.model_dump(mode="json", exclude_none=True)),
                                    version, actor)
            self.seal()
            self._cache = (None, [], "")
        return version

    def delete(self, policy_id: str) -> bool:
        with self.storage.transaction():
            self.load()
            found = self.storage.delete_policy(policy_id)
            self.seal()
            self._cache = (None, [], "")
        return found


__all__ = ["evaluate", "glob_match", "parse_policy", "PolicyEngine", "RiskEngine", "stricter", "now_iso"]
