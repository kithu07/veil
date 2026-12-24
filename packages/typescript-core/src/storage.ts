/** Persistence. `Storage` is the interface; `SQLiteStorage` uses Node's built-in SQLite and the shared schema. */
import { closeSync, mkdirSync, openSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { canonicalJson, nowIso, sha256Hex } from "./canonical.js";
import schema from "./data/schema.json" with { type: "json" };
import { GovernanceError, IncompatibleVersionError, StorageError } from "./errors.js";
import type { ApprovalRequest, ConsentGrant, EvidenceItem, EvidenceReceipt, GovernanceEvent, StoredEvent } from "./models.js";

export const SCHEMA_VERSION = 1;
const GENESIS = "0".repeat(64);
type Doc = Record<string, unknown>;
type Filters = Record<string, SQLInputValue | undefined>;
export interface ExecutionDoc extends Doc {
  id: string; agent_id: string; user_id: string | null; session_id: string | null; status: string; started_at: string; ended_at?: string;
}
export interface PolicyRow { id: string; body: string; version: number }

/**
 * `transaction` must serialise writers across every process sharing the store, and reads inside it must see
 * the latest committed state. Consent depends on both. Failures must throw StorageError.
 */
export interface Storage {
  transaction<T>(fn: () => T): T;
  getMeta(key: string): string | null;
  setMeta(key: string, value: string): void;
  policyRows(): PolicyRow[];
  putPolicy(row: PolicyRow, actor: string): void;
  deletePolicy(id: string): boolean;
  putDoc(table: "agents" | "plugins", id: string, body: Doc): void;
  listDocs(table: "agents" | "plugins"): Doc[];
  putRequest(body: ApprovalRequest): void;
  getRequest(id: string): unknown;
  listRequests(filters?: { status?: string; user_id?: string; binding?: string }, limit?: number): unknown[];
  putGrant(body: ConsentGrant, raw: string, mac: string): void;
  grantRows(filters?: { id?: string; agent_id?: string; action?: string; user_id?: string; status?: string }, limit?: number): Array<{ body: string; mac: string }>;
  putExecution(body: ExecutionDoc): void;
  listExecutions(filters?: { id?: string; user_id?: string }, limit?: number): ExecutionDoc[];
  appendEvent(body: GovernanceEvent): StoredEvent;
  listEvents(filters?: { execution_id?: string; user_id?: string; type?: string }, options?: { afterSeq?: number; limit?: number }): StoredEvent[];
  verifyChain(): { valid: boolean; events: number; head?: string; broken_at_seq?: number };
  putEvidence(body: EvidenceItem): void;
  listEvidence(filters?: { id?: string; execution_id?: string; user_id?: string; source_id?: string }, limit?: number): EvidenceItem[];
  purgeEvidence(before: string): number;
  putReceipt(body: EvidenceReceipt): void;
  listReceipts(filters?: { id?: string; execution_id?: string; user_id?: string }, limit?: number): EvidenceReceipt[];
  /** null if claimed now, else the execution that already holds the key. */
  claimKey(key: string, executionId: string): string | null;
  settleKey(key: string, status: string | null): void;
  close(): void;
}

export class SQLiteStorage implements Storage {
  readonly #db: DatabaseSync;
  #depth = 0;

  constructor(readonly path = ":memory:", options: { busyTimeoutMs?: number } = {}) {
    const timeout = options.busyTimeoutMs ?? 5000;
    try {
      if (path !== ":memory:") {
        mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
        closeSync(openSync(path, "a", 0o600));
      }
      this.#db = new DatabaseSync(path);
      this.#db.exec(`PRAGMA busy_timeout=${Math.trunc(timeout)}`);
      if (path !== ":memory:") this.#useWal(timeout);
      this.#db.exec("PRAGMA synchronous=NORMAL");
      const exists = this.#db.prepare("SELECT 1 FROM sqlite_master WHERE name='meta'").get();
      const found = exists ? this.getMeta("schema_version") : null;
      if (found !== null && Number(found) !== SCHEMA_VERSION)
        throw new IncompatibleVersionError(`${path} uses database schema ${found}; this SDK supports ${SCHEMA_VERSION}. Use matching SDK versions or a separate database file.`);
      if (found === null) {
        this.#db.exec(schema.sql);
        this.#db.prepare("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)").run(String(SCHEMA_VERSION));
      }
    } catch (e) {
      if (e instanceof GovernanceError) throw e;
      throw new StorageError(`cannot open governance database ${path}: ${(e as Error).message}`, { cause: e });
    }
  }

  #useWal(timeout: number): void {
    for (const deadline = Date.now() + timeout; ; ) {
      try { this.#db.exec("PRAGMA journal_mode=WAL"); return; } catch (e) {
        if (!/locked/.test((e as Error).message) || Date.now() >= deadline) throw e;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      }
    }
  }
  #guard<T>(fn: () => T): T {
    try { return fn(); } catch (e) { throw new StorageError(`governance database error: ${(e as Error).message}`, { cause: e }); }
  }
  #run(sql: string, ...args: SQLInputValue[]): number { return this.#guard(() => Number(this.#db.prepare(sql).run(...args).changes)); }
  #all<T>(sql: string, ...args: SQLInputValue[]): T[] { return this.#guard(() => this.#db.prepare(sql).all(...args) as T[]); }
  #where<T>(sql: string, filters: Filters, tail: string, ...args: SQLInputValue[]): T[] {
    const used = Object.entries(filters).filter((e): e is [string, SQLInputValue] => e[1] !== undefined);
    const clause = used.map(([k]) => `${k}=?`).join(" AND ");
    return this.#all<T>(`${sql}${clause ? ` WHERE ${clause}` : ""} ${tail}`, ...used.map(([, v]) => v), ...args);
  }
  #docs<T>(sql: string, filters: Filters, tail: string, limit: number): T[] {
    return this.#where<{ body: string }>(sql, filters, tail, limit).map((r) => JSON.parse(r.body) as T);
  }

  transaction<T>(fn: () => T): T {
    if (this.#depth) {
      this.#depth++;
      try { return fn(); } finally { this.#depth--; }
    }
    this.#guard(() => this.#db.exec("BEGIN IMMEDIATE"));
    this.#depth = 1;
    let result: T;
    try {
      result = fn();
      if (result instanceof Promise) throw new StorageError("a transaction must be synchronous");
    } catch (e) {
      this.#depth = 0;
      try { this.#db.exec("ROLLBACK"); } catch { /* the original error matters more */ }
      throw e;
    }
    this.#depth = 0;
    try { this.#guard(() => this.#db.exec("COMMIT")); } catch (e) {
      try { this.#db.exec("ROLLBACK"); } catch { /* already rolled back */ }
      throw e;
    }
    return result;
  }

  getMeta(key: string): string | null { return this.#all<{ value: string }>("SELECT value FROM meta WHERE key=?", key)[0]?.value ?? null; }
  setMeta(key: string, value: string): void {
    this.#run("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value);
  }
  policyRows(): PolicyRow[] { return this.#all("SELECT id, body, version FROM policies ORDER BY id"); }
  putPolicy(row: PolicyRow, actor: string): void {
    this.#run("INSERT INTO policies VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body, version=excluded.version, " +
      "updated_at=excluded.updated_at, updated_by=excluded.updated_by", row.id, row.body, row.version, nowIso(), actor);
  }
  deletePolicy(id: string): boolean { return this.#run("DELETE FROM policies WHERE id=?", id) > 0; }
  putDoc(table: "agents" | "plugins", id: string, body: Doc): void {
    this.#run(`INSERT INTO ${table} VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body, updated_at=excluded.updated_at`, id, JSON.stringify(body), nowIso());
  }
  listDocs(table: "agents" | "plugins"): Doc[] {
    return this.#all<{ body: string; updated_at: string }>(`SELECT body, updated_at FROM ${table} ORDER BY updated_at DESC`)
      .map((r) => ({ ...(JSON.parse(r.body) as Doc), updated_at: r.updated_at }));
  }
  putRequest(b: ApprovalRequest): void {
    this.#run("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status, body=excluded.body",
      b.id, b.status, b.user_id, b.agent_id, b.binding, b.created_at, b.expires_at, JSON.stringify(b));
  }
  getRequest(id: string): unknown { return this.#docs("SELECT body FROM requests", { id }, "LIMIT ?", 1)[0] ?? null; }
  listRequests(filters: { status?: string; user_id?: string; binding?: string } = {}, limit = 100): unknown[] {
    return this.#docs("SELECT body FROM requests", { ...filters }, "ORDER BY created_at DESC, rowid DESC LIMIT ?", limit);
  }
  putGrant(b: ConsentGrant, raw: string, mac: string): void {
    this.#run("INSERT INTO grants VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status, body=excluded.body, mac=excluded.mac",
      b.id, b.status, b.user_id, b.agent_id, b.action, b.granted_at, raw, mac);
  }
  grantRows(filters: { id?: string; agent_id?: string; action?: string; user_id?: string; status?: string } = {}, limit = 500): Array<{ body: string; mac: string }> {
    return this.#where("SELECT body, mac FROM grants", { ...filters }, "ORDER BY granted_at DESC, rowid DESC LIMIT ?", limit);
  }
  putExecution(b: ExecutionDoc): void {
    this.#run("INSERT INTO executions VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status, ended_at=excluded.ended_at, body=excluded.body",
      b.id, b.agent_id, b.user_id, b.session_id, b.status, b.started_at, b.ended_at ?? null, JSON.stringify(b));
  }
  listExecutions(filters: { id?: string; user_id?: string } = {}, limit = 100): ExecutionDoc[] {
    return this.#docs("SELECT body FROM executions", { ...filters }, "ORDER BY started_at DESC, rowid DESC LIMIT ?", limit);
  }
  appendEvent(body: GovernanceEvent): StoredEvent {
    return this.transaction(() => {
      const prev = this.#all<{ hash: string }>("SELECT hash FROM events ORDER BY seq DESC LIMIT 1")[0]?.hash ?? GENESIS;
      const raw = canonicalJson(body);
      const hash = sha256Hex(prev + raw);
      this.#run("INSERT INTO events (id,type,timestamp,execution_id,user_id,agent_id,body,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?,?)",
        body.id, body.type, body.timestamp, body.execution_id, body.user_id, body.agent_id, raw, prev, hash);
      return { ...body, seq: this.#all<{ seq: number }>("SELECT last_insert_rowid() AS seq")[0]!.seq, prev_hash: prev, hash };
    });
  }
  listEvents(filters: { execution_id?: string; user_id?: string; type?: string } = {}, options: { afterSeq?: number; limit?: number } = {}): StoredEvent[] {
    const used = Object.entries(filters).filter(([, v]) => v !== undefined) as Array<[string, string]>;
    const clause = ["seq>?", ...used.map(([k]) => `${k}=?`)].join(" AND ");
    return this.#all<{ seq: number; body: string; prev_hash: string; hash: string }>(
      `SELECT seq, body, prev_hash, hash FROM events WHERE ${clause} ORDER BY seq LIMIT ?`, options.afterSeq ?? 0, ...used.map(([, v]) => v), options.limit ?? 10_000)
      .map((r) => ({ ...(JSON.parse(r.body) as GovernanceEvent), seq: r.seq, prev_hash: r.prev_hash, hash: r.hash }));
  }
  verifyChain(): { valid: boolean; events: number; head?: string; broken_at_seq?: number } {
    let [prev, count, after] = [GENESIS, 0, 0];
    type Row = { seq: number; id: string; type: string; execution_id: string | null; user_id: string | null; agent_id: string | null; body: string; prev_hash: string; hash: string };
    for (;;) {
      const rows = this.#all<Row>("SELECT seq, id, type, execution_id, user_id, agent_id, body, prev_hash, hash FROM events WHERE seq>? ORDER BY seq LIMIT 2000", after);
      if (!rows.length) return { valid: true, events: count, head: prev };
      for (const r of rows) {
        let ok = r.prev_hash === prev && sha256Hex(prev + r.body) === r.hash;
        if (ok) {
          const b = JSON.parse(r.body) as GovernanceEvent;
          ok = b.id === r.id && b.type === r.type && b.execution_id === r.execution_id && b.user_id === r.user_id && b.agent_id === r.agent_id;
        }
        if (!ok) return { valid: false, events: count, broken_at_seq: r.seq };
        [prev, count, after] = [r.hash, count + 1, r.seq];
      }
    }
  }
  putEvidence(b: EvidenceItem): void {
    this.#run("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)", b.id, b.execution_id, b.user_id, b.source_id, b.content_hash, b.retrieved_at, JSON.stringify(b));
  }
  listEvidence(filters: { id?: string; execution_id?: string; user_id?: string; source_id?: string } = {}, limit = 500): EvidenceItem[] {
    return this.#docs("SELECT body FROM evidence", { ...filters }, "ORDER BY retrieved_at DESC, rowid DESC LIMIT ?", limit);
  }
  /** Drop stored excerpts older than `before`; hashes and metadata stay for traceability. */
  purgeEvidence(before: string): number {
    return this.transaction(() => {
      let n = 0;
      for (const r of this.#all<{ id: string; body: string }>("SELECT id, body FROM evidence WHERE retrieved_at<?", before)) {
        const doc = JSON.parse(r.body) as EvidenceItem;
        if (doc.excerpt === null) continue;
        this.#run("UPDATE evidence SET body=? WHERE id=?", JSON.stringify({ ...doc, excerpt: null, metadata: { ...doc.metadata, excerpt_purged: true } }), r.id);
        n++;
      }
      return n;
    });
  }
  putReceipt(b: EvidenceReceipt): void {
    this.#run("INSERT INTO receipts VALUES (?,?,?,?,?,?)", b.receipt_id, b.execution_id, b.agent_id, b.user_id, b.generated_at, JSON.stringify(b));
  }
  listReceipts(filters: { id?: string; execution_id?: string; user_id?: string } = {}, limit = 100): EvidenceReceipt[] {
    return this.#docs("SELECT body FROM receipts", { ...filters }, "ORDER BY generated_at DESC, rowid DESC LIMIT ?", limit);
  }
  claimKey(key: string, executionId: string): string | null {
    if (this.#run("INSERT OR IGNORE INTO idempotency VALUES (?,?,'started',?)", key, executionId, nowIso())) return null;
    return this.#all<{ execution_id: string }>("SELECT execution_id FROM idempotency WHERE key=?", key)[0]!.execution_id;
  }
  settleKey(key: string, status: string | null): void {
    if (status === null) this.#run("DELETE FROM idempotency WHERE key=?", key);
    else this.#run("UPDATE idempotency SET status=? WHERE key=?", status, key);
  }
  close(): void { this.#db.close(); }
}
