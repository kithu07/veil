import json
from pathlib import Path

import pytest

from governance_os import Governance

ROOT = Path(__file__).resolve().parents[3]
VECTORS = ROOT / "schemas" / "conformance"


def vectors(name):
    return json.loads((VECTORS / f"{name}.json").read_text("utf-8"))


@pytest.fixture
def make(tmp_path):
    made = []

    def build(*args, **kw):
        kw.setdefault("data_dir", tmp_path / "gov")
        kw.setdefault("on_ask", "raise")
        gov = Governance(*args, **kw)
        made.append(gov)
        return gov
    yield build
    for gov in made:
        gov.close()


def types(gov, execution_id):
    return [e["type"] for e in gov.get_audit(execution_id)]
