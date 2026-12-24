"""Canonical JSON (RFC 8785), hashing, ids, time and resource normalisation.

The TypeScript SDK must produce identical bytes; see schemas/conformance/canonical.json.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any, List, Optional

DEFAULTS = json.loads((Path(__file__).parent / "data" / "defaults.json").read_text("utf-8"))


def _number(value: float) -> str:
    """Format a float the way ECMAScript does."""
    if not math.isfinite(value):
        raise ValueError("NaN and Infinity cannot be represented in canonical JSON")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    _, digits_tuple, exponent = Decimal(repr(abs(value))).as_tuple()
    digits = "".join(map(str, digits_tuple)).lstrip("0")
    stripped = digits.rstrip("0")
    exponent = int(exponent) + len(digits) - len(stripped)
    digits = stripped
    k, n = len(digits), len(digits) + exponent
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * -n + digits
    else:
        e = n - 1
        mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
        body = f"{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + body


_SURROGATE = re.compile("[\ud800-\udfff]")


def _string(value: str) -> str:
    """Like JSON.stringify: raw UTF-8, with unpaired surrogates escaped so the result is always encodable."""
    return _SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", json.dumps(value, ensure_ascii=False))


def _encode(value: Any, out: List[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, Enum):
        _encode(value.value, out)
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, int):
        # Integers beyond 2**53 are not exact in JavaScript, so they follow double formatting.
        out.append(str(value) if abs(value) <= 2**53 else _number(float(value)))
    elif isinstance(value, float):
        out.append(_number(value))
    elif isinstance(value, dict):
        out.append("{")
        items = sorted(((str(k), v) for k, v in value.items()),
                       key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        for i, (k, v) in enumerate(items):
            if i:
                out.append(",")
            out.append(_string(k) + ":")
            _encode(v, out)
        out.append("}")
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, v in enumerate(value):
            if i:
                out.append(",")
            _encode(v, out)
        out.append("]")
    else:
        raise TypeError(f"{type(value).__name__} cannot be represented in canonical JSON")


def canonical_json(value: Any) -> str:
    out: List[str] = []
    _encode(value, out)
    return "".join(out)


def sha256_hex(data: Any) -> str:
    raw = data if isinstance(data, bytes) else str(data).encode("utf-8", "surrogatepass")
    return hashlib.sha256(raw).hexdigest()


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(16)}"


def iso(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def now_iso(offset_seconds: float = 0) -> str:
    return iso(datetime.now(timezone.utc) + timedelta(seconds=offset_seconds))


def parse_time(value: str) -> datetime:
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamps must include a timezone, for example 2026-01-31T09:00:00Z")
    return dt


_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")


def normalize_resource(resource: str) -> str:
    """Resolve '.', '..' and duplicate slashes so a path cannot dodge a pattern by spelling.

    This is textual. It does not follow symlinks or decode percent-encoding.
    """
    if "/" not in resource:
        return resource
    match = _SCHEME.match(resource)
    prefix = match.group(0) if match else ""
    rest = resource[len(prefix):]
    query = ""
    if prefix:
        cut = min([i for i in (rest.find("?"), rest.find("#")) if i >= 0], default=-1)
        if cut >= 0:
            rest, query = rest[:cut], rest[cut:]
    absolute, trailing = rest.startswith("/"), rest.endswith("/") and len(rest) > 1
    parts: List[str] = []
    for part in rest.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not absolute:
                parts.append("..")
            continue
        parts.append(part)
    body = ("/" if absolute else "") + "/".join(parts)
    if trailing and parts:
        body += "/"
    return prefix + body + query


def snapshot(value: Any) -> Any:
    """Copy plain containers so a caller cannot change arguments after they were approved."""
    if type(value) is dict:
        return {k: snapshot(v) for k, v in value.items()}
    if type(value) in (list, tuple, set):
        return type(value)(snapshot(v) for v in value)
    return bytes(value) if type(value) is bytearray else value


def _opaque(value: Any) -> Any:
    return {"$object": type(value).__name__, "repr_sha256": sha256_hex(repr(value))}


def jsonable(value: Any, depth: int = 0, opaque: Any = None) -> Any:
    """Best-effort conversion of arbitrary tool data to JSON types."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, Enum):
        return jsonable(value.value, depth, opaque)
    if isinstance(value, (bytes, bytearray)):
        return {"$bytes_sha256": sha256_hex(bytes(value)), "length": len(value)}
    if depth > 40:
        raise ValueError("data is nested too deeply")
    if isinstance(value, dict):
        out: dict = {}
        for k, v in value.items():
            name = str(k)
            out[name if name not in out else f"{name} ({type(k).__name__})"] = jsonable(v, depth + 1, opaque)
        return out
    if isinstance(value, (list, tuple)):
        return [jsonable(v, depth + 1, opaque) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((jsonable(v, depth + 1, opaque) for v in value), key=str)
    if hasattr(value, "model_dump"):
        return jsonable(value.model_dump(), depth + 1, opaque)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "__dataclass_fields__"):
        return {f: jsonable(getattr(value, f), depth + 1, opaque) for f in value.__dataclass_fields__}
    if opaque is not None:
        return opaque(value)
    raise TypeError(f"{type(value).__name__} is not JSON-serialisable")


def safe_jsonable(value: Any) -> Any:
    """Never raises for unknown types: they become a type name and a digest of their repr."""
    return jsonable(value, opaque=_opaque)


def optional_iso(value: Optional[str]) -> Optional[str]:
    return None if value is None else iso(parse_time(value))
