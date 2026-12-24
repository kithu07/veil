import sys
import textwrap

import pytest
from conftest import types

from governance_os import Plugin, PluginManifest, ProcessPlugin
from governance_os.errors import *  # noqa: F403


def manifest(**kw):
    return PluginManifest(**{"id": "test-plugin", "name": "T", "version": "1.2.0", "category": "policy", "required_capabilities": ["decide"], **kw})


class Freeze(Plugin):
    manifest = manifest(config_schema={"type": "object", "required": ["word"], "properties": {"word": {"type": "string"}}, "additionalProperties": False})

    def initialize(self, config):
        self.word = config["word"]

    def before_execution(self, request):
        self.seen = request
        return {"effect": "DENY", "reason": "frozen"} if self.word in request["action"] else None


def child(tmp_path, body, name="child-plugin", caps='["decide"]', timeout=5.0):
    path = tmp_path / f"{name}.py"
    path.write_text(textwrap.dedent(f"""
        import os, sys, time
        from governance_os import Plugin, PluginManifest
        from governance_os.plugin_host import serve
        class P(Plugin):
            manifest = PluginManifest(id="{name}", name="C", version="1.0.0", category="policy", required_capabilities={caps})
    """) + textwrap.indent(textwrap.dedent(body), "    ") + "\nserve(P())\n")
    return ProcessPlugin([sys.executable, str(path)], timeout=timeout)


def test_registration_rules(make):
    gov = make()
    with pytest.raises(PluginError, match="trusted=True"):
        gov.register_plugin(Freeze(), grant=["decide"], config={"word": "x"})
    with pytest.raises(PluginError, match="not granted"):
        gov.register_plugin(Freeze(), trusted=True, config={"word": "x"})
    with pytest.raises(PluginError, match="did not request"):
        gov.register_plugin(Freeze(), trusted=True, grant=["decide", "output.read"], config={"word": "x"})
    for bad in ({}, {"word": 1}, {"word": "x", "z": 1}):
        with pytest.raises(PluginError):
            gov.register_plugin(Freeze(), trusted=True, grant=["decide"], config=bad)

    class Old(Freeze):
        manifest = manifest(api_version="2.0")

    class Needs(Freeze):
        manifest = manifest(id="needs", dependencies={"test-plugin": ">=2.0"})
    with pytest.raises(PluginError, match="plugin API"):
        gov.register_plugin(Old(), trusted=True, grant=["decide"])
    gov.register_plugin(Freeze(), trusted=True, grant=["decide"], config={"word": "x"})
    with pytest.raises(PluginError, match="needs plugin"):
        gov.register_plugin(Needs(), trusted=True, grant=["decide"])
    with pytest.raises(PluginError, match="already"):
        gov.register_plugin(Freeze(), trusted=True, grant=["decide"], config={"word": "x"})


def test_plugin_decides_and_can_be_disabled(make):
    gov, plugin = make(policy={"default": "allow"}), Freeze()
    gov.register_plugin(plugin, trusted=True, grant=["decide"], config={"word": "pay"})
    tool = gov.protect_tool(lambda secret: 1, name="pay")
    with pytest.raises(ActionDenied, match="frozen"):
        tool("s")
    assert "args_preview" not in plugin.seen and "args_digest" not in plugin.seen
    gov.set_plugin_enabled("test-plugin", False, actor="root")
    assert tool("s") == 1
    gov.storage.set_meta("plugin-disabled:test-plugin", "forged")
    with pytest.raises(ActionDenied):
        tool("s")


def test_isolated_plugin(make, tmp_path, monkeypatch):
    monkeypatch.setenv("MY_SECRET", "x")
    gov = make(policy={"default": "allow"})
    gov.register_plugin(child(tmp_path, """
        def before_execution(self, r):
            print("noise on stdout")
            return {"effect": "DENY" if "MY_SECRET" in os.environ or r["action"] == "pay" else "ALLOW", "reason": "child"}
    """), grant=["decide"])
    assert gov.protect_tool(lambda: 1, name="ok")() == 1
    with pytest.raises(ActionDenied, match="child"):
        gov.protect_tool(lambda: 1, name="pay")()


@pytest.mark.parametrize("body", ["os._exit(1)", "time.sleep(9)", "raise ValueError('x')", "return {'effect': 'SURE'}", "return 7",
                                  "os.write(1, b'garbage\\n'); return None"])
def test_misbehaving_plugin_blocks(make, tmp_path, body):
    gov, ran = make(policy={"default": "allow"}), []
    plugin = child(tmp_path, f"def before_execution(self, r):\n    {body}\n", timeout=5.0)
    gov.register_plugin(plugin, grant=["decide"])
    plugin.timeout = 0.5
    with pytest.raises(PolicyIndeterminate):
        gov.protect_tool(lambda: ran.append(1), name="t")()
    assert ran == []


def test_plugin_restart_limit(make, tmp_path):
    gov = make(policy={"default": "allow"})
    gov.register_plugin(child(tmp_path, "def before_execution(self, r):\n    os._exit(1)\n"), grant=["decide"])
    tool = gov.protect_tool(lambda: 1, name="t")
    for _ in range(6):
        with pytest.raises(PolicyIndeterminate):
            tool()
    assert "too many times" in gov.storage.list_docs("plugins")[0]["last_error"]


def test_evidence_and_verifier_plugins(make):
    class Sources(Plugin):
        manifest = manifest(id="sources", category="evidence_source", required_capabilities=["evidence.write", "events.write"])

        def collect_evidence(self, result):
            assert "result" not in result
            return [{"source_id": "db", "text": "Assam grows tea.", "completeness": "full"}]

        def after_execution(self, result):
            return [{"note": "password=hunter2"}]

    class Judge(Plugin):
        manifest = manifest(id="judge", category="verification", required_capabilities=["verify"])
        invent = False

        def verify_claims(self, data):
            assert "text" not in data["evidence"][0]
            ids = ["evd_made_up"] if self.invent else [data["evidence"][0]["id"]]
            return [{"claim_id": c["claim_id"], "status": "SUPPORTED", "evidence_ids": ids, "explanation": "ok"} for c in data["claims"]]
    gov, judge = make(policy={"default": "allow"}), Judge()
    gov.register_plugin(Sources(), trusted=True, grant=["evidence.write", "events.write"])
    gov.register_plugin(judge, trusted=True, grant=["verify"])
    tool = gov.protect_tool(lambda: None, name="t")

    def run():
        with gov.execution("a") as e:
            tool()
            return e.finish("Copper conducts heat rapidly.")
    r = run()
    assert r.receipt.claims[0].method == "plugin:judge" and r.evidence[0].captured_by == "plugin:sources"
    assert "hunter2" not in str(gov.get_audit(r.audit_id))
    judge.invent = True
    r = run()
    assert r.receipt.claims[0].status.value == "INSUFFICIENT_EVIDENCE" and "PLUGIN_ERROR" in types(gov, r.audit_id)


def test_otel_bridge(make):
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from governance_os.otel import attach
    exporter, provider = InMemorySpanExporter(), TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    gov = make(policy={"default": "allow"})
    attach(gov, provider.get_tracer("t"))
    gov.protect_tool(lambda: 1, name="t")()
    names = [s.name for s in exporter.get_finished_spans()]
    assert "governance.action_executed" in names
