"""Vectors shared with the TypeScript SDK."""
import pytest
from conftest import ROOT, vectors

from governance_os.canonical import canonical_json, normalize_resource, parse_time
from governance_os.errors import PolicyValidationError
from governance_os.models import RISK_ORDER, Claim, Effect, GovernanceRequest, SourceType
from governance_os.policy import RiskEngine, evaluate, parse_policy
from governance_os.proof.citations import check_syntax
from governance_os.proof.evidence import Capture, EvidenceConfig, to_live
from governance_os.proof.extraction import HeuristicExtractor
from governance_os.proof.verification import LexicalVerifier
from governance_os.redaction import Redactor

CANON, POLICY, CLAIMS = vectors("canonical"), vectors("policy"), vectors("claims")


@pytest.mark.parametrize("case", CANON["canonical"])
def test_canonical(case):
    assert canonical_json(case["value"]) == case["expected"]


@pytest.mark.parametrize("raw,expected", CANON["resources"])
def test_resources(raw, expected):
    assert normalize_resource(raw) == expected


@pytest.mark.parametrize("raw,expected", CANON["redaction"])
def test_redaction(raw, expected):
    assert Redactor().text(raw) == expected


@pytest.mark.parametrize("case", POLICY["cases"], ids=lambda c: c["name"])
def test_policy(case):
    req = GovernanceRequest(**case["request"])
    effect, _, _, threshold = evaluate([parse_policy(p) for p in case["policies"]], req, parse_time(POLICY["now"]))
    risk = RiskEngine().assess(req)
    if effect is Effect.ALLOW and threshold and RISK_ORDER.index(risk) >= RISK_ORDER.index(threshold):
        effect = Effect.ASK
    assert effect.value == case["effect"]
    if "risk" in case:
        assert risk.value == case["risk"]


@pytest.mark.parametrize("policy", POLICY["invalid"])
def test_invalid_policy(policy):
    with pytest.raises(PolicyValidationError):
        parse_policy(policy)


@pytest.mark.parametrize("case", CLAIMS["extraction"])
def test_extraction(case):
    claims = HeuristicExtractor().extract(case["text"])
    assert [c.text for c in claims] == case["claims"]
    if "citations" in case:
        assert [c.citations for c in claims] == case["citations"]


@pytest.mark.parametrize("case", CLAIMS["verification"], ids=lambda c: c["claim"][:30] + c["status"])
def test_verification(case):
    live = [to_live(Capture(SourceType.WEB_PAGE, f"s{i}", t, completeness=case.get("completeness", "full")),
                    config=EvidenceConfig(), redactor=Redactor(), captured_by=case.get("captured_by", "runtime"))
            for i, t in enumerate(case["evidence"])]
    claim = HeuristicExtractor().extract(case["claim"])[0]
    out = LexicalVerifier().verify([claim], live)[0]
    assert out.status.value == case["status"], out
    assert out.conflict == case.get("conflict", False)


@pytest.mark.parametrize("url,valid,domain", CLAIMS["citations"])
def test_citation_syntax(url, valid, domain):
    check = check_syntax(url)
    assert (check.valid_syntax, check.domain) == (valid, domain)


def test_bundled_data_matches_shared_source():
    for name in ("defaults.json", "schema.sql"):
        assert (ROOT / "packages/python-core/src/governance_os/data" / name).read_bytes() == (ROOT / "schemas/shared" / name).read_bytes()


def test_claim_defaults_to_not_checked():
    assert Claim(text="x").status.value == "NOT_CHECKED"
