import json

import pytest
from conftest import types

from governance_os import Capture, EvidenceConfig, EvidenceReceipt, SourceType, render_text, verify_receipt
from governance_os.errors import *  # noqa: F403

ALLOW = {"default": "allow"}
PAGES = {"https://a.test/1": "India has a population of 1.4 billion people.", "https://b.test/2": "Kerala has a coastline of 590 km."}


def fetch_page(url):
    return {"url": url, "title": "Page", "content": PAGES[url]}


def research(gov, output, *urls):
    fetch = gov.protect_tool(fetch_page, action="web.fetch", resource="{url}")
    with gov.execution("r") as run:
        for u in urls:
            fetch(u)
        return run.finish(output)


def test_receipt_end_to_end(make):
    gov = make(policy=ALLOW, sign_receipts=True)
    r = research(gov, "India has 1.4 billion people in its population [1]. Kerala has a coastline of 700 km. Pigs can fly quickly.\n\n[1]: https://a.test/1", *PAGES)
    receipt = r.receipt
    assert [c.status.value for c in receipt.claims] == ["SUPPORTED", "CONTRADICTED", "INSUFFICIENT_EVIDENCE"]
    assert receipt.summary.model_dump() == {"total_claims": 3, "supported": 1, "partially_supported": 0, "contradicted": 1, "unverified": 1}
    ids = {e.id for e in receipt.sources}
    assert all(set(c.evidence_ids) <= ids for c in receipt.claims) and len(ids) == 2
    assert receipt.citations[0].retrieved_in_execution and receipt.citations[0].relevance == 1
    nodes = {n["id"] for n in receipt.provenance["nodes"]}
    assert all(e["from"] in nodes and e["to"] in nodes for e in receipt.provenance["edges"])
    stored = gov.get_receipt(receipt.receipt_id)
    key = gov.keyring.public_key()[1]
    assert verify_receipt(stored, key) == {"hash_valid": True, "signed": True, "signature_valid": True}
    assert verify_receipt(json.loads(stored.model_dump_json()), key)["signature_valid"]
    forged = stored.model_dump(mode="json")
    forged["claims"][2]["status"] = "SUPPORTED"
    assert not verify_receipt(forged, key)["hash_valid"]
    assert "Pigs can fly" in render_text(receipt) and "Provenance establishes traceability" in render_text(receipt)
    assert {"SOURCE_RETRIEVED", "CLAIM_EXTRACTED", "CLAIM_VERIFIED", "EVIDENCE_GENERATED", "RECEIPT_CREATED"} <= set(types(gov, r.audit_id))


def test_fabricated_and_irrelevant_citations(make):
    r = research(make(policy=ALLOW), "Kerala has a coastline of 590 km (https://a.test/1). India has a population of 1.4 billion (https://made.up/x).", *PAGES)
    by_url = {c.url: c for c in r.receipt.citations}
    assert "never retrieved" in by_url["https://made.up/x"].issue
    assert "does not appear" in by_url["https://a.test/1"].issue
    assert any("not retrieved" in x for x in r.receipt.claims[1].limitations)


def test_no_citations_no_evidence(make):
    r = research(make(policy=ALLOW), "Copper conducts electricity well.")
    assert r.receipt.claims[0].evidence_ids == [] and any("no citations" in x for x in r.receipt.limitations)


def test_repeated_and_changed_sources(make, monkeypatch):
    gov = make(policy=ALLOW)
    r = research(gov, "x", "https://a.test/1", "https://a.test/1")
    assert len(r.evidence) == 1 and types(gov, r.audit_id).count("SOURCE_RETRIEVED") == 2
    monkeypatch.setitem(PAGES, "https://a.test/1", "Something else entirely now.")
    assert "changed_since" in research(gov, "x", "https://a.test/1").evidence[0].metadata


def test_network_citation_checks(make):
    gov = make(policy=ALLOW, check_links=True)
    replies = {"https://ok.test/": {"status": 200, "final_url": "https://ok.test/new", "redirects": ["https://ok.test/new"], "hash": "h", "length": 5},
               "https://gone.test/": {"status": 404, "final_url": "https://gone.test/", "redirects": [], "hash": "h", "length": 5}}

    def fake(url):
        if url not in replies:
            raise TimeoutError
        return replies[url]
    gov._fetch = fake
    r = research(gov, "Tea is popular in Assam (https://ok.test/). Tea is popular in Goa (https://gone.test/). Tea is popular in Pune (https://down.test/).")
    ok, gone, down = r.receipt.citations
    assert ok.accessible and ok.redirects and ok.issue  # reachable, yet still never retrieved by the agent
    assert gone.accessible is False and gone.http_status == 404
    assert down.accessible is False and "TimeoutError" in down.issue
    assert r.receipt.claims[0].status.value == "INSUFFICIENT_EVIDENCE"  # HTTP 200 is not support


def test_search_snippets_are_not_full_sources(make):
    gov = make(policy=ALLOW)
    search = gov.protect_tool(lambda q: {"results": [{"url": "https://a.test/1", "snippet": PAGES["https://a.test/1"]}]}, name="search")
    with gov.execution("r") as run:
        search("india")
        r = run.finish("India has a population of 1.4 billion people.")
    assert r.evidence[0].source_type is SourceType.SEARCH_RESULT and r.receipt.claims[0].status.value == "PARTIALLY_SUPPORTED"


@pytest.mark.parametrize("result", [None, 5, float("nan"), b"\xff\x00", object(), {"url": 3}, [1, {"a": 2}], {"results": "x"}, "\ud800"])
def test_malformed_tool_results_do_not_break_the_tool(make, result):
    gov = make(policy=ALLOW)
    tool = gov.protect_tool(lambda: result, name="t")
    with gov.execution("r") as run:
        assert tool() is result
        r = run.finish("Fine weather today in Pune.")
    assert r.receipt is not None


def test_failures_inside_proof_are_reported(make):
    class Broken:
        name = "broken"

        def extract(self, text):
            raise RuntimeError

        def verify(self, claims, evidence):
            raise RuntimeError
    r = research(make(policy=ALLOW, extractor=Broken()), "Copper conducts electricity.")
    assert r.receipt.claims == [] and any("extraction failed" in x for x in r.receipt.limitations)
    r = research(make(policy=ALLOW, verifier=Broken()), "Copper conducts electricity.")
    assert r.receipt.claims[0].status.value == "NOT_CHECKED"
    gov = make(policy=ALLOW)
    gov.storage.put_receipt = lambda body: 1 / 0
    r = research(gov, "Copper conducts electricity.")
    assert r.receipt is None and r.status == "partial" and r.warnings and "RECEIPT_FAILED" in types(gov, r.audit_id)


def test_evidence_mapper_failure_and_streams(make):
    gov = make(policy=ALLOW)
    bad = gov.protect_tool(lambda: "x", name="bad", evidence=lambda r, c: 1 / 0)
    stream = gov.protect_tool(lambda: (i for i in range(3)), name="stream")
    with gov.execution("r") as run:
        assert bad() == "x" and list(stream()) == [0, 1, 2]
        r = run.finish("Copper conducts electricity.")
    assert sum("could not be captured" in x or "stream" in x for x in r.receipt.limitations) == 2


def test_failed_run_keeps_partial_receipt(make):
    gov = make(policy=ALLOW)
    fetch = gov.protect_tool(fetch_page)
    with pytest.raises(RuntimeError):
        with gov.execution("r") as run:
            fetch("https://a.test/1")
            raise RuntimeError
    row = gov.storage.list_receipts(execution_id=run.id)[0]
    assert row["execution_status"] == "failed" and len(row["sources"]) == 1


def test_retention_and_storage_modes(make):
    gov = make(policy=ALLOW, evidence=EvidenceConfig(store="none"))
    r = research(gov, "India has a population of 1.4 billion people.", "https://a.test/1")
    assert r.receipt.claims[0].status.value == "SUPPORTED" and r.evidence[0].excerpt is None and not r.receipt.claims[0].supporting
    gov = make(policy=ALLOW)
    r = research(gov, "x", "https://b.test/2")
    make(evidence=EvidenceConfig(retention_days=0))
    row = gov.storage.list_evidence(id=r.evidence[0].id)[0]
    assert row["excerpt"] is None and row["content_hash"] == r.evidence[0].content_hash


def test_registered_evidence_and_standalone_verification(make):
    gov = make()
    item = gov.register_evidence(Capture(SourceType.DOCUMENT, "contract.pdf", "The lease ends in 2031."))
    assert item.captured_by == "application"
    claim = gov.verify_claims(["The lease ends in 2031."], [item])[0]
    assert claim.status.value == "SUPPORTED" and claim.assessment.evidence_quality == "asserted"
    assert EvidenceReceipt.model_json_schema()["title"] == "EvidenceReceipt"
