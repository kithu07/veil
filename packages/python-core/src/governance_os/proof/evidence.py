"""Turns what a tool actually returned into evidence items."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Union

from ..canonical import canonical_json, jsonable, sha256_hex
from ..models import EvidenceItem, Observation, SourceType
from ..redaction import Redactor

MAX_ITEMS = 100
MAX_TEXT = 500_000


@dataclass
class Capture:
    """One observed source. `text` is held in memory for the execution; what is stored is configurable."""
    source_type: SourceType
    source_id: str
    text: str
    source_url: Optional[str] = None
    title: Optional[str] = None
    completeness: str = "full"
    observation: Observation = Observation.TOOL_OUTPUT
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class LiveEvidence:
    item: EvidenceItem
    text: str


EvidenceMapper = Callable[[Any, Dict[str, Any]], Union[Capture, List[Capture], None]]


@dataclass
class EvidenceConfig:
    store: str = "excerpt"  # excerpt | none
    max_excerpt: int = 2000
    retention_days: Optional[int] = None


def _first(d: Dict[str, Any], *names: str) -> Any:
    return next((d[n] for n in names if d.get(n) not in (None, "")), None)


def _from_record(d: Dict[str, Any], tool: str, default: SourceType) -> Optional[Capture]:
    url = _first(d, "url", "href", "link", "source_url")
    source = url or _first(d, "path", "source", "document_id", "uri")
    body, snippet = _first(d, "content", "text", "body", "page_content"), _first(d, "snippet", "summary", "description")
    if not isinstance(source, str) or not isinstance(body or snippet, str):
        return None
    is_web = isinstance(url, str) and url.startswith(("http://", "https://"))
    kind = SourceType.WEB_PAGE if is_web else SourceType.DOCUMENT
    if not body:
        kind = SourceType.SEARCH_RESULT
    elif default is not SourceType.TOOL_RESULT:
        kind = default
    title = _first(d, "title", "name")
    return Capture(kind, source, body or snippet, source_url=url if is_web else None,
                   title=title if isinstance(title, str) else None,
                   completeness="full" if body else "snippet",
                   observation=Observation.DIRECT if body else Observation.TOOL_OUTPUT)


def default_mapper(result: Any, call: Dict[str, Any]) -> List[Capture]:
    """Recognises records with a url/path and content; anything else becomes one tool result."""
    default: SourceType = call.get("source_type") or SourceType.TOOL_RESULT
    fallback_id = call["resource"] if call["resource"] != "unspecified" else f"tool:{call['tool']}"
    data = jsonable(result)
    if data is None:
        return []
    records = data if isinstance(data, list) else None
    if isinstance(data, dict):
        records = next((data[k] for k in ("results", "documents", "items") if isinstance(data.get(k), list)), [data])
    if records and all(isinstance(r, dict) for r in records):
        found = [_from_record(r, call["tool"], default) for r in records]
        if all(found):
            return [f for f in found if f]
    text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
    observation = Observation.TOOL_OUTPUT if default is SourceType.TOOL_RESULT else Observation.DIRECT
    return [Capture(default, fallback_id, text, observation=observation)]


def _strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def echoes_input(text: str, args: Any) -> bool:
    """True if the tool mostly returned what the agent passed in, which is not independent evidence."""
    body = " ".join(text.split())
    if len(body) < 20:
        return False
    for s in _strings(args):
        s = " ".join(s.split())
        if len(s) >= 40 and (s in body or body in s):
            return True
    return False


def to_live(capture: Capture, *, config: EvidenceConfig, redactor: Redactor, **identity: Any) -> LiveEvidence:
    text = capture.text if isinstance(capture.text, str) else canonical_json(jsonable(capture.text))
    excerpt = None
    if config.store == "excerpt":
        excerpt = redactor.text(text[:config.max_excerpt + 200])[:config.max_excerpt]
    metadata = redactor.value(jsonable(capture.metadata))
    if len(text) > MAX_TEXT:
        metadata["analysed_chars"] = MAX_TEXT
    item = EvidenceItem(
        source_type=capture.source_type, source_id=redactor.text(capture.source_id),
        source_url=redactor.text(capture.source_url) if capture.source_url else None,
        title=capture.title, content_hash=sha256_hex(text), content_length=len(text), excerpt=excerpt,
        excerpt_truncated=len(text) > config.max_excerpt, completeness=capture.completeness,
        observation=capture.observation, metadata=metadata, **identity)
    return LiveEvidence(item, text[:MAX_TEXT])
