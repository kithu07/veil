/** Canonical JSON (RFC 8785), hashing, ids, time and resource normalisation. Mirrors the Python SDK. */
import { createHash, randomBytes } from "node:crypto";
import defaults from "./data/defaults.json" with { type: "json" };

export const DEFAULTS = defaults;
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("NaN and Infinity cannot be represented in canonical JSON");
    return JSON.stringify(value === 0 ? 0 : value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value as object).filter(([, v]) => v !== undefined);
    entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)); // UTF-16 code units, as the RFC requires
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
  }
  throw new TypeError(`${typeof value} cannot be represented in canonical JSON`);
}

export const sha256Hex = (data: string | Uint8Array): string => createHash("sha256").update(data).digest("hex");
export const newId = (prefix: string): string => `${prefix}_${randomBytes(16).toString("hex")}`;
export const nowIso = (offsetMs = 0): string => new Date(Date.now() + offsetMs).toISOString();

export function parseTime(value: string): Date {
  const date = new Date(value);
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/.test(value.trim()) || Number.isNaN(date.getTime()))
    throw new Error("timestamps must include a timezone, for example 2026-01-31T09:00:00Z");
  return date;
}

/** Resolve '.', '..' and duplicate slashes. Textual only: no symlinks, no percent-decoding. */
export function normalizeResource(resource: string): string {
  if (!resource.includes("/")) return resource;
  const prefix = /^[A-Za-z][A-Za-z0-9+.\-]*:\/\//.exec(resource)?.[0] ?? "";
  let rest = resource.slice(prefix.length);
  let query = "";
  if (prefix) {
    const cut = rest.search(/[?#]/);
    if (cut >= 0) [rest, query] = [rest.slice(0, cut), rest.slice(cut)];
  }
  const absolute = rest.startsWith("/");
  const trailing = rest.endsWith("/") && rest.length > 1;
  const parts: string[] = [];
  for (const part of rest.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (parts.length && parts.at(-1) !== "..") parts.pop();
      else if (!absolute) parts.push("..");
    } else parts.push(part);
  }
  return prefix + (absolute ? "/" : "") + parts.join("/") + (trailing && parts.length ? "/" : "") + query;
}

const isPlain = (v: unknown): v is Record<string, unknown> => {
  if (typeof v !== "object" || v === null) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};
export { isPlain };

/** Copy plain containers so a caller cannot change arguments after they were approved. */
export function snapshot<T>(value: T): T {
  if (Array.isArray(value)) return value.map(snapshot) as T;
  if (isPlain(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, snapshot(v)])) as T;
  if (value instanceof Map) return new Map([...value].map(([k, v]) => [snapshot(k), snapshot(v)])) as T;
  if (value instanceof Set) return new Set([...value].map(snapshot)) as T;
  if (value instanceof Date) return new Date(value) as T;
  if (value instanceof Uint8Array) return Uint8Array.from(value) as T;
  return value;
}

const identities = new WeakMap<object, string>();
function identity(value: object): string {
  let id = identities.get(value);
  if (!id) identities.set(value, (id = randomBytes(8).toString("hex")));
  return id;
}

/** Convert arbitrary tool data to JSON. Unknown objects become a type name and a per-object identity. */
export function toJson(value: unknown, depth = 0): Json {
  if (value === null || value === undefined) return null;
  switch (typeof value) {
    case "boolean": case "string": return value;
    case "number": return Number.isFinite(value) ? value : String(value);
    case "bigint": return value.toString();
    case "symbol": return value.toString();
    case "function": return { $object: "function", id: identity(value) };
  }
  if (depth > 40) throw new Error("data is nested too deeply");
  if (Array.isArray(value)) return value.map((v) => toJson(v, depth + 1));
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? "Invalid Date" : value.toISOString();
  if (value instanceof URL) return value.href;
  if (value instanceof Uint8Array) return { $bytes_sha256: sha256Hex(value), length: value.length };
  if (value instanceof Map) return { $map: [...value].map((e) => toJson(e, depth + 1)) };
  if (value instanceof Set) return [...value].map((v) => toJson(v, depth + 1));
  if (value instanceof Error) return { $error: value.name, message: value.message };
  if (isPlain(value)) {
    const out: Record<string, Json> = Object.create(null);
    for (const [k, v] of Object.entries(value)) if (v !== undefined) out[k] = toJson(v, depth + 1);
    return out;
  }
  return { $object: value.constructor?.name ?? "Object", id: identity(value) };
}
