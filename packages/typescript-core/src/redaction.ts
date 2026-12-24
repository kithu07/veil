/** Secret redaction for anything that reaches logs, prompts or stored excerpts. */
import { DEFAULTS, isPlain, type Json } from "./canonical.js";

export const REDACTED = "[REDACTED]";

/** Pattern-based, so it reduces leakage of common secret shapes and cannot catch everything. */
export class Redactor {
  readonly #patterns: RegExp[];
  readonly #keys = new RegExp(DEFAULTS.redaction_keys, "i");
  readonly #assign = new RegExp(`(?<![A-Za-z0-9])(${DEFAULTS.redaction_keys})(\\s*[=:]\\s*)([^\\s&,;"']{3,})`, "gi");

  constructor(extra: Iterable<string | RegExp> = []) {
    this.#patterns = [...DEFAULTS.redaction_patterns, ...extra].map((p) =>
      typeof p === "string" ? new RegExp(p, "g") : new RegExp(p.source, p.flags.includes("g") ? p.flags : p.flags + "g"));
  }

  text(value: string): string {
    for (const p of this.#patterns) value = value.replace(p, REDACTED);
    return value.replace(this.#assign, (_, key: string, sep: string) => key + sep + REDACTED);
  }

  value<T extends Json>(value: T): Json {
    if (typeof value === "string") return this.text(value);
    if (Array.isArray(value)) return value.map((v) => this.value(v));
    if (isPlain(value)) {
      const empty = (v: unknown) => v === null || v === "" || (typeof v === "object" && Object.keys(v as object).length === 0);
      return Object.fromEntries(Object.entries(value as Record<string, Json>).map(([k, v]) =>
        [k, this.#keys.test(k) && !empty(v) ? REDACTED : this.value(v)]));
    }
    return value;
  }

  /** Redacted copy with long strings shortened, for approval prompts. */
  preview(value: Json, limit = 500): Json {
    const shorten = (v: Json): Json => {
      if (typeof v === "string") return v.length > limit ? `${v.slice(0, limit)}… [${v.length - limit} more characters]` : v;
      if (Array.isArray(v)) return [...v.slice(0, 50).map(shorten), ...(v.length > 50 ? [`… [${v.length - 50} more items]`] : [])];
      if (isPlain(v)) return Object.fromEntries(Object.entries(v as Record<string, Json>).map(([k, x]) => [k, shorten(x)]));
      return v;
    };
    return shorten(this.value(value));
  }
}
