// skillproof — detached signatures over a proof's canonical pre-image.
//
// A proof MAY be signed so a consumer can confirm WHO attested it (an unsigned
// proof is valid but caps out at tier T1). Two schemes, matching the family:
//   - "hmac:<hex>"     — HMAC-sha256 for closed loops (shared secret).
//   - "ed25519:<hex>"  — asymmetric for open, cross-org verification.
// skillproof verifies a supplied signature; it does NOT manage keys or trust
// roots — that is the consumer's PKI, recorded only as `provenance.signer`.

import { createHmac, timingSafeEqual, sign as cryptoSign, verify as cryptoVerify, generateKeyPairSync } from "node:crypto";
import { canonicalize } from "./hash.js";

// The pre-image both schemes sign: the proof's canonical form (id + signature
// excluded by `canonicalize`), as bytes.
function preimage(record) {
  return Buffer.from(canonicalize(record));
}

// generateKeypair() → { publicKey, privateKey } PEM strings (ed25519).
export function generateKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKey, privateKey };
}

// signHmac(record, secret) → "hmac:<hex>".
export function signHmac(record, secret) {
  return "hmac:" + createHmac("sha256", secret).update(preimage(record)).digest("hex");
}

// signAsym(record, privateKeyPem) → "ed25519:<hex>".
export function signAsym(record, privateKeyPem) {
  if (typeof privateKeyPem !== "string" || privateKeyPem.length === 0) {
    throw new Error("skillproof: signAsym needs a PKCS#8 private-key PEM");
  }
  return "ed25519:" + cryptoSign(null, preimage(record), privateKeyPem).toString("hex");
}

// verifySignature(record, key) → boolean. Dispatches on the signature's scheme
// prefix; `key` is the shared secret (hmac) or the public-key PEM (ed25519). A
// missing/malformed signature, wrong length, or bad key returns false — never
// throws (a verifier is a predicate, not a crash).
export function verifySignature(record, key) {
  const sig = record && record.signature;
  if (typeof sig !== "string") return false;

  if (sig.startsWith("hmac:")) {
    const hex = sig.slice(5);
    if (!/^[0-9a-f]{64}$/.test(hex)) return false;
    const expected = signHmac(record, key).slice(5);
    const a = Buffer.from(hex, "hex");
    const b = Buffer.from(expected, "hex");
    return a.length === b.length && timingSafeEqual(a, b);
  }

  if (sig.startsWith("ed25519:")) {
    const hex = sig.slice(8);
    if (!/^[0-9a-f]{128}$/.test(hex)) return false;
    if (typeof key !== "string" || key.length === 0) return false;
    let bytes;
    try {
      bytes = Buffer.from(hex, "hex");
    } catch {
      return false;
    }
    if (bytes.length !== 64) return false;
    try {
      return cryptoVerify(null, preimage(record), key, bytes);
    } catch {
      return false;
    }
  }

  return false; // unknown scheme
}
