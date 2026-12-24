"""Writes JSON Schema files from the Python models. `--check` fails if the files are out of date."""
import json
import sys
from pathlib import Path

from governance_os import models as m
from governance_os.plugins import PluginManifest

ROOT = Path(__file__).resolve().parents[1] / "schemas"
FILES = {"events/governance-event": m.GovernanceEvent, "policies/policy": m.Policy, "consent/approval-request": m.ApprovalRequest,
         "consent/approval-decision": m.ApprovalDecision, "consent/consent-grant": m.ConsentGrant, "evidence/evidence-item": m.EvidenceItem,
         "evidence/claim": m.Claim, "receipts/evidence-receipt": m.EvidenceReceipt, "policies/plugin-manifest": PluginManifest}
stale = []
for name, model in FILES.items():
    path = ROOT / f"{name}.schema.json"
    text = json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema", **model.model_json_schema()}, indent=2) + "\n"
    if "--check" in sys.argv:
        if not path.exists() or path.read_text() != text:
            stale.append(name)
    else:
        path.write_text(text)
if stale:
    sys.exit(f"out of date: {', '.join(stale)}. Run scripts/generate-schemas.py")
