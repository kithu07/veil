"""Citation checks. Network access is opt-in; URLs come from model output and are treated as hostile."""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urljoin, urlsplit

from ..canonical import now_iso, sha256_hex
from ..models import CitationCheck, Claim
from .evidence import LiveEvidence
from .text import analyse

MAX_BYTES, MAX_REDIRECTS = 2_000_000, 5


def check_syntax(url: str) -> CitationCheck:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        parts.port  # raises for an invalid port
        ok = parts.scheme in ("http", "https") and bool(host) and " " not in url and ("." in host or host == "localhost")
    except ValueError:
        ok, host = False, ""
    return CitationCheck(url=url, valid_syntax=ok, domain=host.lower() or None if ok else None,
                         issue=None if ok else "not a valid http(s) URL")


def _public_address(host: str, port: int) -> str:
    """Resolve once and connect to that address, so DNS cannot change between check and use."""
    addresses = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        mapped = getattr(ip, "ipv4_mapped", None)
        if not (mapped or ip).is_global or ip.is_multicast:
            raise PermissionError("the address is not public")
    return sorted(addresses, key=lambda a: ":" in a)[0]


def fetch(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """GET without credentials or cookies, public addresses only, re-checked on every redirect."""
    redirects: List[str] = []
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("unsupported redirect target")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        sock = socket.create_connection((_public_address(parts.hostname, port), port), timeout=timeout)
        try:
            if parts.scheme == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=parts.hostname)
            conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
            conn.sock = sock
            conn.request("GET", (parts.path or "/") + (f"?{parts.query}" if parts.query else ""),
                         headers={"User-Agent": "governance-os citation-check", "Accept-Encoding": "identity",
                                  "Host": parts.netloc.rpartition("@")[2]})
            response = conn.getresponse()
            location = response.getheader("Location")
            if response.status in (301, 302, 303, 307, 308) and location:
                url = urljoin(url, location)
                redirects.append(url)
                continue
            body = response.read(MAX_BYTES)
            return {"status": response.status, "final_url": url, "redirects": redirects, "hash": sha256_hex(body),
                    "length": len(body)}
        finally:
            sock.close()
    raise ValueError("too many redirects")


def check_citations(urls: Sequence[str], claims: Sequence[Claim], evidence: Sequence[LiveEvidence],
                    network: bool = False, fetcher: Any = fetch) -> List[CitationCheck]:
    by_url: Dict[str, LiveEvidence] = {e.item.source_url: e for e in evidence if e.item.source_url}
    out = []
    for url in urls:
        check = check_syntax(url)
        live: Optional[LiveEvidence] = by_url.get(url)
        update: Dict[str, Any] = {"retrieved_in_execution": live is not None}
        if live:
            update["evidence_id"] = live.item.id
            terms = analyse(live.text).terms
            scores = [len(t & terms) / len(t) for c in claims if url in c.citations for t in [analyse(c.text).terms] if t]
            if scores:
                update["relevance"] = round(max(scores), 4)
                if max(scores) < 0.5:
                    update["issue"] = "the source was retrieved but does not appear to discuss the claim citing it"
        elif check.valid_syntax:
            update["issue"] = "never retrieved during this execution, so it may be invented"
        if network and check.valid_syntax:
            update.update(network_checked=True, checked_at=now_iso())
            try:
                got = fetcher(url)
                ok = 200 <= got["status"] < 300 and got["length"] > 0
                update.update(accessible=ok, http_status=got["status"], redirects=got["redirects"], final_url=got["final_url"])
                if live:
                    update["content_matches_evidence"] = got["hash"] == live.item.content_hash
                if not ok:
                    update["issue"] = f"the source responded with HTTP {got['status']}"
            except Exception as exc:
                update.update(accessible=False, issue=f"the source could not be reached ({type(exc).__name__})")
        out.append(check.model_copy(update=update))
    return out
