import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach } from "vitest";
import { Governance, type GovernanceOptions } from "../src/index.js";

export const ROOT = new URL("../../../", import.meta.url).pathname;
export const vectors = (name: string): any => JSON.parse(readFileSync(`${ROOT}schemas/conformance/${name}.json`, "utf8"));
const made: Governance[] = [];
const dirs: string[] = [];
export function tempDir(): string { const d = mkdtempSync(join(tmpdir(), "gov-")); dirs.push(d); return d; }
export function make(options: GovernanceOptions = {}): Governance {
  const gov = new Governance({ dataDir: options.dataDir ?? join(tempDir(), "gov"), onAsk: "throw", log: () => {}, ...options });
  made.push(gov);
  return gov;
}
afterEach(async () => {
  for (const g of made.splice(0)) await g.close();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
export const types = (gov: Governance, id: string): string[] => gov.getAudit(id).map((e) => e.type);
export const user = (id: string) => ({ id, role: "user" as const });
export const admin = { id: "root", role: "admin" as const };
/** The rejection itself, so tests can inspect it. */
export async function failure(p: Promise<unknown>): Promise<any> {
  try { await p; } catch (e) { return e; }
  throw new Error("expected a rejection");
}
