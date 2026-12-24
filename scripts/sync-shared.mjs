// Copies schemas/shared into both SDKs. Tests fail if the copies drift.
import { copyFileSync, readFileSync, writeFileSync } from "node:fs";
const shared = new URL("../schemas/shared/", import.meta.url);
const py = new URL("../packages/python-core/src/governance_os/data/", import.meta.url);
const ts = new URL("../packages/typescript-core/src/data/", import.meta.url);
for (const name of ["defaults.json", "schema.sql"]) copyFileSync(new URL(name, shared), new URL(name, py));
copyFileSync(new URL("defaults.json", shared), new URL("defaults.json", ts));
writeFileSync(new URL("schema.json", ts), JSON.stringify({ sql: readFileSync(new URL("schema.sql", shared), "utf8") }) + "\n");
