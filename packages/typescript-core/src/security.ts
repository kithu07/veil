/** Local key material, MACs and receipt signing. Key files are shared with the Python SDK. */
import { createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify, type KeyObject } from "node:crypto";
import { existsSync, linkSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex } from "./canonical.js";
import { ConfigurationError } from "./errors.js";

/** Create a private file atomically; if another process won the race, use theirs. */
function createOnce(directory: string, name: string, data: string): string {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const path = join(directory, name);
  const tmp = join(directory, `.${name}.${randomBytes(6).toString("hex")}`);
  writeFileSync(tmp, data, { mode: 0o600, flag: "wx" });
  try { linkSync(tmp, path); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e; } finally { unlinkSync(tmp); }
  return readFileSync(path, "utf8");
}

const equal = (a: string, b: string): boolean => {
  const [x, y] = [Buffer.from(a), Buffer.from(b)];
  return x.length === y.length && timingSafeEqual(x, y);
};

/** Keys live next to the database with owner-only permissions, or only in memory. */
export class Keyring {
  readonly #key: Buffer;
  #signer: KeyObject | null = null;
  constructor(private readonly directory: string | null) {
    if (directory === null) { this.#key = randomBytes(32); return; }
    const path = join(directory, "hmac.key");
    const raw = existsSync(path) ? readFileSync(path, "utf8") : createOnce(directory, "hmac.key", randomBytes(32).toString("hex"));
    this.#key = Buffer.from(raw.trim(), "hex");
    if (this.#key.length !== 32) throw new ConfigurationError(`${path} is not a valid 32-byte key`);
  }
  mac(purpose: string, data: string): string {
    return createHmac("sha256", this.#key).update(`${purpose}\0${data}`).digest("hex");
  }
  check(purpose: string, data: string, mac: string | null | undefined): boolean { return equal(this.mac(purpose, data), mac ?? ""); }

  #load(): KeyObject {
    if (!this.#signer) {
      const path = this.directory && join(this.directory, "receipt-signing.pem");
      const fresh = () => generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      const pem = path && existsSync(path) ? readFileSync(path, "utf8") : this.directory ? createOnce(this.directory, "receipt-signing.pem", fresh()) : fresh();
      this.#signer = createPrivateKey(pem);
    }
    return this.#signer;
  }
  publicKey(): { keyId: string; publicKey: string } {
    const x = createPublicKey(this.#load()).export({ format: "jwk" }).x!;
    return { keyId: sha256Hex(Buffer.from(x, "base64url")).slice(0, 16), publicKey: x };
  }
  sign(message: string): { keyId: string; signature: string } {
    return { keyId: this.publicKey().keyId, signature: sign(null, Buffer.from(message), this.#load()).toString("base64url") };
  }
}
export { equal as constantTimeEqual };

export function verifySignature(publicKey: string, signature: string, message: string): boolean {
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKey }, format: "jwk" });
    return verify(null, Buffer.from(message), key, Buffer.from(signature, "base64url"));
  } catch { return false; }
}
