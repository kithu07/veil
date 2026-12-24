"""Persistence. `Storage` is the interface; `SQLiteStorage` is the only implementation shipped."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from .canonical import canonical_json, now_iso, sha256_hex
from .errors import IncompatibleVersionError, StorageError

SCHEMA_VERSION = 1
GENESIS = "0" * 64
JSON = Dict[str, Any]


class Storage(ABC):
    """Implementations must make `transaction()` serialise writers across every process sharing the
    store, and make reads inside it see the latest committed state. Consent depends on both.
    Failures must raise StorageError."""

    @abstractmethod
    def transaction(self) -> Any: ...
    @abstractmethod
    def get_meta(self, key: str) -> Optional[str]: ...
    @abstractmethod
    def set_meta(self, key: str, value: str) -> None: ...
    @abstractmethod
    def policy_rows(self) -> List[Tuple[str, str, int]]: ...
    @abstractmethod
    def put_policy(self, id: str, body: str, version: int, actor: str) -> None: ...
    @abstractmethod
    def delete_policy(self, id: str) -> bool: ...
    @abstractmethod
    def put_doc(self, table: str, id: str, body: JSON) -> None: ...
    @abstractmethod
    def list_docs(self, table: str) -> List[JSON]: ...
    @abstractmethod
    def put_request(self, body: JSON) -> None: ...
    @abstractmethod
    def get_request(self, id: str) -> Optional[JSON]: ...
    @abstractmethod
    def list_requests(self, *, status: Optional[str] = None, user_id: Optional[str] = None,
                      binding: Optional[str] = None, limit: int = 100) -> List[JSON]: ...
    @abstractmethod
    def put_grant(self, body: JSON, raw: str, mac: str) -> None: ...
    @abstractmethod
    def grant_rows(self, *, id: Optional[str] = None, agent_id: Optional[str] = None,
                   action: Optional[str] = None, user_id: Optional[str] = None,
                   status: Optional[str] = None, limit: int = 500) -> List[Tuple[str, str]]: ...
    @abstractmethod
    def put_execution(self, body: JSON) -> None: ...
    @abstractmethod
    def list_executions(self, *, id: Optional[str] = None, user_id: Optional[str] = None,
                        limit: int = 100) -> List[JSON]: ...
    @abstractmethod
    def append_event(self, body: JSON) -> JSON: ...
    @abstractmethod
    def list_events(self, *, execution_id: Optional[str] = None, user_id: Optional[str] = None,
                    types: Optional[Sequence[str]] = None, after_seq: int = 0, limit: int = 1000,
                    newest: bool = False) -> List[JSON]: ...
    @abstractmethod
    def verify_chain(self) -> JSON: ...
    @abstractmethod
    def put_evidence(self, body: JSON) -> None: ...
    @abstractmethod
    def list_evidence(self, *, id: Optional[str] = None, execution_id: Optional[str] = None,
                      user_id: Optional[str] = None, source_id: Optional[str] = None,
                      limit: int = 500) -> List[JSON]: ...
    @abstractmethod
    def purge_evidence(self, before: str) -> int: ...
    @abstractmethod
    def put_receipt(self, body: JSON) -> None: ...
    @abstractmethod
    def list_receipts(self, *, id: Optional[str] = None, execution_id: Optional[str] = None,
                      user_id: Optional[str] = None, limit: int = 100) -> List[JSON]: ...
    @abstractmethod
    def claim_key(self, key: str, execution_id: str) -> Optional[str]: ...
    @abstractmethod
    def settle_key(self, key: str, status: Optional[str]) -> None: ...
    @abstractmethod
    def event_counts(self, user_id: Optional[str] = None) -> Dict[str, int]: ...
    @abstractmethod
    def close(self) -> None: ...


class SQLiteStorage(Storage):
    def __init__(self, path: str = ":memory:", *, busy_timeout: float = 5.0) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._depth = 0
        try:
            if path != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                Path(path).touch(mode=0o600, exist_ok=True)
            self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=busy_timeout)
            if path != ":memory:":
                self._use_wal(busy_timeout)
            self._db.execute("PRAGMA synchronous=NORMAL")
            found = None
            if self._db.execute("SELECT 1 FROM sqlite_master WHERE name='meta'").fetchone():
                found = self.get_meta("schema_version")
            if found is not None and int(found) != SCHEMA_VERSION:
                raise IncompatibleVersionError(
                    f"{path} uses database schema {found}; this SDK supports {SCHEMA_VERSION}. "
                    "Use matching SDK versions or a separate database file.")
            if found is None:
                self._db.executescript((Path(__file__).parent / "data" / "schema.sql").read_text("utf-8"))
                self._db.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        except (sqlite3.Error, OSError) as exc:
            raise StorageError(f"cannot open governance database {path}: {exc}") from exc

    def _use_wal(self, timeout: float) -> None:
        """Switching journal mode can report 'locked' at once, ignoring the busy timeout, when several
        processes create the database together."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                self._db.execute("PRAGMA journal_mode=WAL")
                return
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)

    def _run(self, sql: str, args: Sequence[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            try:
                return self._db.execute(sql, args)
            except sqlite3.Error as exc:
                raise StorageError(f"governance database error: {exc}") from exc

    def _all(self, sql: str, args: Sequence[Any] = ()) -> List[Any]:
        with self._lock:
            return self._run(sql, args).fetchall()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            if self._depth:  # nested: join the outer transaction
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                return
            self._run("BEGIN IMMEDIATE")
            self._depth = 1
            try:
                yield
            except BaseException:
                self._depth = 0
                try:
                    self._db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            self._depth = 0
            try:
                self._run("COMMIT")
            except StorageError:
                try:
                    self._db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def _where(self, sql: str, filters: Dict[str, Any], tail: str, args: Sequence[Any] = ()) -> List[Any]:
        used = {k: v for k, v in filters.items() if v is not None}
        clause = " AND ".join(f"{k}=?" for k in used)
        return self._all(f"{sql}{' WHERE ' + clause if clause else ''} {tail}", [*used.values(), *args])

    def get_meta(self, key: str) -> Optional[str]:
        rows = self._all("SELECT value FROM meta WHERE key=?", (key,))
        return rows[0][0] if rows else None

    def set_meta(self, key: str, value: str) -> None:
        self._run("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def policy_rows(self) -> List[Tuple[str, str, int]]:
        return self._all("SELECT id, body, version FROM policies ORDER BY id")

    def put_policy(self, id: str, body: str, version: int, actor: str) -> None:
        self._run("INSERT INTO policies VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body, "
                  "version=excluded.version, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                  (id, body, version, now_iso(), actor))

    def delete_policy(self, id: str) -> bool:
        return self._run("DELETE FROM policies WHERE id=?", (id,)).rowcount > 0

    def put_doc(self, table: str, id: str, body: JSON) -> None:
        assert table in ("agents", "plugins")
        self._run(f"INSERT INTO {table} VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body, "
                  "updated_at=excluded.updated_at", (id, json.dumps(body), now_iso()))

    def list_docs(self, table: str) -> List[JSON]:
        assert table in ("agents", "plugins")
        return [{**json.loads(b), "updated_at": t}
                for b, t in self._all(f"SELECT body, updated_at FROM {table} ORDER BY updated_at DESC")]

    def put_request(self, body: JSON) -> None:
        self._run("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                  "status=excluded.status, body=excluded.body",
                  (body["id"], body["status"], body.get("user_id"), body["agent_id"], body["binding"],
                   body["created_at"], body["expires_at"], json.dumps(body)))

    def get_request(self, id: str) -> Optional[JSON]:
        rows = self._all("SELECT body FROM requests WHERE id=?", (id,))
        return json.loads(rows[0][0]) if rows else None

    def list_requests(self, *, status: Optional[str] = None, user_id: Optional[str] = None,
                      binding: Optional[str] = None, limit: int = 100) -> List[JSON]:
        rows = self._where("SELECT body FROM requests", {"status": status, "user_id": user_id, "binding": binding},
                           "ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,))
        return [json.loads(r[0]) for r in rows]

    def put_grant(self, body: JSON, raw: str, mac: str) -> None:
        self._run("INSERT INTO grants VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                  "status=excluded.status, body=excluded.body, mac=excluded.mac",
                  (body["id"], body["status"], body.get("user_id"), body["agent_id"], body["action"],
                   body["granted_at"], raw, mac))

    def grant_rows(self, *, id: Optional[str] = None, agent_id: Optional[str] = None,
                   action: Optional[str] = None, user_id: Optional[str] = None,
                   status: Optional[str] = None, limit: int = 500) -> List[Tuple[str, str]]:
        return self._where("SELECT body, mac FROM grants",
                           {"id": id, "agent_id": agent_id, "action": action, "user_id": user_id, "status": status},
                           "ORDER BY granted_at DESC, rowid DESC LIMIT ?", (limit,))

    def put_execution(self, body: JSON) -> None:
        self._run("INSERT INTO executions VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                  "status=excluded.status, ended_at=excluded.ended_at, body=excluded.body",
                  (body["id"], body["agent_id"], body.get("user_id"), body.get("session_id"), body["status"],
                   body["started_at"], body.get("ended_at"), json.dumps(body)))

    def list_executions(self, *, id: Optional[str] = None, user_id: Optional[str] = None,
                        limit: int = 100) -> List[JSON]:
        return [json.loads(r[0]) for r in self._where(
            "SELECT body FROM executions", {"id": id, "user_id": user_id},
            "ORDER BY started_at DESC, rowid DESC LIMIT ?", (limit,))]

    def append_event(self, body: JSON) -> JSON:
        with self.transaction():
            rows = self._all("SELECT hash FROM events ORDER BY seq DESC LIMIT 1")
            prev = rows[0][0] if rows else GENESIS
            raw = canonical_json(body)
            digest = sha256_hex(prev + raw)
            cur = self._run("INSERT INTO events (id,type,timestamp,execution_id,user_id,agent_id,body,prev_hash,hash) "
                            "VALUES (?,?,?,?,?,?,?,?,?)",
                            (body["id"], body["type"], body["timestamp"], body.get("execution_id"),
                             body.get("user_id"), body.get("agent_id"), raw, prev, digest))
            return {**body, "seq": cur.lastrowid, "prev_hash": prev, "hash": digest}

    def list_events(self, *, execution_id: Optional[str] = None, user_id: Optional[str] = None,
                    types: Optional[Sequence[str]] = None, after_seq: int = 0, limit: int = 1000,
                    newest: bool = False) -> List[JSON]:
        where, args = ["seq>?"], [after_seq]  # type: Tuple[List[str], List[Any]]
        if execution_id is not None:
            where.append("execution_id=?"); args.append(execution_id)
        if user_id is not None:
            where.append("user_id=?"); args.append(user_id)
        if types:
            where.append(f"type IN ({','.join('?' * len(types))})"); args.extend(types)
        rows = self._all(f"SELECT seq, body, prev_hash, hash FROM events WHERE {' AND '.join(where)} "
                         f"ORDER BY seq {'DESC' if newest else 'ASC'} LIMIT ?", [*args, limit])
        return [{**json.loads(b), "seq": s, "prev_hash": p, "hash": h} for s, b, p, h in rows]

    def verify_chain(self) -> JSON:
        prev, count, after = GENESIS, 0, 0
        while True:
            rows = self._all("SELECT seq, id, type, execution_id, user_id, agent_id, body, prev_hash, hash "
                             "FROM events WHERE seq>? ORDER BY seq LIMIT 2000", (after,))
            if not rows:
                break
            for seq, id_, type_, execution, user, agent, body, prev_hash, digest in rows:
                try:
                    parsed = json.loads(body)
                    columns_match = (parsed["id"], parsed["type"], parsed.get("execution_id"),
                                     parsed.get("user_id"), parsed.get("agent_id")) == (id_, type_, execution, user, agent)
                except Exception:
                    columns_match = False
                if prev_hash != prev or sha256_hex(prev + body) != digest or not columns_match:
                    return {"valid": False, "events": count, "broken_at_seq": seq, "event_id": id_}
                prev, count, after = digest, count + 1, seq
        return {"valid": True, "events": count, "head": prev}

    def put_evidence(self, body: JSON) -> None:
        self._run("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
                  (body["id"], body.get("execution_id"), body.get("user_id"), body["source_id"],
                   body["content_hash"], body["retrieved_at"], json.dumps(body)))

    def list_evidence(self, *, id: Optional[str] = None, execution_id: Optional[str] = None,
                      user_id: Optional[str] = None, source_id: Optional[str] = None,
                      limit: int = 500) -> List[JSON]:
        return [json.loads(r[0]) for r in self._where(
            "SELECT body FROM evidence",
            {"id": id, "execution_id": execution_id, "user_id": user_id, "source_id": source_id},
            "ORDER BY retrieved_at DESC, rowid DESC LIMIT ?", (limit,))]

    def purge_evidence(self, before: str) -> int:
        """Drop stored excerpts older than `before`; hashes and metadata stay for traceability."""
        n = 0
        with self.transaction():
            for id_, body in self._all("SELECT id, body FROM evidence WHERE retrieved_at<?", (before,)):
                doc = json.loads(body)
                if doc.get("excerpt") is not None:
                    doc["excerpt"] = None
                    doc.setdefault("metadata", {})["excerpt_purged"] = True
                    self._run("UPDATE evidence SET body=? WHERE id=?", (json.dumps(doc), id_))
                    n += 1
        return n

    def put_receipt(self, body: JSON) -> None:
        self._run("INSERT INTO receipts VALUES (?,?,?,?,?,?)",
                  (body["receipt_id"], body["execution_id"], body["agent_id"], body.get("user_id"),
                   body["generated_at"], json.dumps(body)))

    def list_receipts(self, *, id: Optional[str] = None, execution_id: Optional[str] = None,
                      user_id: Optional[str] = None, limit: int = 100) -> List[JSON]:
        return [json.loads(r[0]) for r in self._where(
            "SELECT body FROM receipts", {"id": id, "execution_id": execution_id, "user_id": user_id},
            "ORDER BY generated_at DESC, rowid DESC LIMIT ?", (limit,))]

    def claim_key(self, key: str, execution_id: str) -> Optional[str]:
        """None if claimed now, else the execution that already holds the key."""
        cur = self._run("INSERT OR IGNORE INTO idempotency VALUES (?,?,'started',?)", (key, execution_id, now_iso()))
        if cur.rowcount:
            return None
        return self._all("SELECT execution_id FROM idempotency WHERE key=?", (key,))[0][0]

    def settle_key(self, key: str, status: Optional[str]) -> None:
        if status is None:
            self._run("DELETE FROM idempotency WHERE key=?", (key,))
        else:
            self._run("UPDATE idempotency SET status=? WHERE key=?", (status, key))

    def event_counts(self, user_id: Optional[str] = None) -> Dict[str, int]:
        return dict(self._where("SELECT type, COUNT(*) FROM events", {"user_id": user_id}, "GROUP BY type"))

    def close(self) -> None:
        with self._lock:
            self._db.close()
