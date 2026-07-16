// skillproof playground — HMAC-sha256 signatures via WebCrypto, over the REAL
// canonical pre-image. (The Node core also offers ed25519; the playground uses
// HMAC so it works in every browser without key-management ceremony.)
import { canonicalize } from "./hash-browser.js";

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
export async function signHmac(record, secret) {
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(secret), new TextEncoder().encode(canonicalize(record)));
  return "hmac:" + hex(sig);
}
export async function verifySignature(record, secret) {
  const sig = record && record.signature;
  if (typeof sig !== "string" || !sig.startsWith("hmac:") || !/^[0-9a-f]{64}$/.test(sig.slice(5))) return false;
  const expected = await signHmac(record, secret);
  return sig === expected; // both derived from the same canonical pre-image
}
