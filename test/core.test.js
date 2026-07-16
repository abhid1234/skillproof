import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalize, computeId } from "../src/hash.js";
import { signHmac, signAsym, verifySignature, generateKeypair } from "../src/sign.js";
import { actionImplies, resourceMatches, capabilitiesCover } from "../src/capability.js";
import { validateProof, validateCapability } from "../src/schema.js";
import { deriveTier, tierAtLeast } from "../src/tier.js";

const baseProof = (over = {}) => ({
  skillproof_version: 1,
  skill: { name: "s", content_hash: "sha256:" + "a".repeat(64), version: 1 },
  capabilities: [{ action: "fs.read", resource: "*.pdf" }],
  verification: { tier: "T1", gates: [{ id: "G1", pass: true }, { id: "G4", pass: true }] },
  ...over,
});

// --- hash / canonicalize ----------------------------------------------------
test("canonicalize excludes id and signature; id is stable across signing", () => {
  const rec = baseProof();
  const id1 = computeId(rec);
  assert.equal(computeId({ ...rec, id: id1 }), id1, "id excluded from its own preimage");
  assert.equal(computeId({ ...rec, signature: "hmac:" + "f".repeat(64) }), id1, "signature excluded");
});

// --- signatures -------------------------------------------------------------
test("HMAC signature verifies and rejects tampering + hex-length attacks", () => {
  const rec = { ...baseProof(), id: "sha256:" + "b".repeat(64) };
  rec.signature = signHmac(rec, "secret");
  assert.equal(verifySignature(rec, "secret"), true);
  assert.equal(verifySignature(rec, "wrong"), false);
  assert.equal(verifySignature({ ...rec, signature: rec.signature + "gg" }, "secret"), false);
  const tampered = { ...rec, capabilities: [{ action: "*", resource: "*" }] };
  assert.equal(verifySignature(tampered, "secret"), false, "tamper breaks the signature");
});

test("ed25519 signature verifies with the public key only", () => {
  const { publicKey, privateKey } = generateKeypair();
  const rec = { ...baseProof(), id: "sha256:" + "c".repeat(64) };
  rec.signature = signAsym(rec, privateKey);
  assert.equal(verifySignature(rec, publicKey), true);
  assert.equal(verifySignature({ ...rec, signature: rec.signature.slice(0, -4) + "0000" }, publicKey), false);
});

// --- capability matching ----------------------------------------------------
test("actionImplies is downward-only", () => {
  assert.equal(actionImplies("fs", "fs.write"), true);
  assert.equal(actionImplies("fs.write", "fs"), false);
  assert.equal(actionImplies("*", "net.fetch"), true);
});

test("resourceMatches: unbounded observed scope needs a * declaration", () => {
  assert.equal(resourceMatches("out/**", "out/a/b.txt"), true);
  assert.equal(resourceMatches("out/**", "src/x.js"), false);
  assert.equal(resourceMatches("out/**", "*"), false, "observed * only covered by declared *");
  assert.equal(resourceMatches("*", "*"), true);
});

test("capabilitiesCover combines both axes", () => {
  const declared = [{ action: "fs", resource: "out/**" }];
  assert.equal(capabilitiesCover(declared, { action: "fs.write", resource: "out/x" }), true);
  assert.equal(capabilitiesCover(declared, { action: "net.fetch", resource: "*" }), false);
});

// --- schema -----------------------------------------------------------------
test("validateProof accepts a well-formed proof and rejects bad shapes", () => {
  assert.equal(validateProof(baseProof()).valid, true);
  assert.equal(validateProof(baseProof({ skillproof_version: 2 })).valid, false);
  assert.equal(validateProof(baseProof({ capabilities: [{ action: "FS.WRITE", resource: "x" }] })).valid, false);
  assert.equal(validateProof(baseProof({ verification: { tier: "T9", gates: [] } })).valid, false);
  assert.equal(validateCapability({ action: "*", resource: "*" }).valid, true);
});

test("validateProof rejects non-JSON values (cycle-safe)", () => {
  const p = baseProof();
  p.capabilities[0].note = undefined;
  assert.equal(validateProof(p).valid, false);
  const cyc = baseProof();
  cyc.verification.self = cyc.verification;
  assert.doesNotThrow(() => validateProof(cyc));
  assert.equal(validateProof(cyc).valid, false);
});

// --- tier derivation --------------------------------------------------------
test("deriveTier climbs T1→T4 with signature + gates", () => {
  // unsigned → T1 regardless of gates
  assert.equal(deriveTier(baseProof(), { signatureValid: false }).tier, "T1");
  // signed + G1 → T2
  assert.equal(deriveTier(baseProof({ verification: { tier: "T1", gates: [{ id: "G1", pass: true }] } }), { signatureValid: true }).tier, "T2");
  // signed + G1 + G4 + caps → T3
  assert.equal(deriveTier(baseProof(), { signatureValid: true }).tier, "T3");
  // + G2 + G3 → T4
  const t4 = baseProof({ verification: { tier: "T1", gates: [{ id: "G1", pass: true }, { id: "G4", pass: true }, { id: "G2", pass: true }, { id: "G3", pass: true }] } });
  assert.equal(deriveTier(t4, { signatureValid: true }).tier, "T4");
  // signed but G1 fails → capped at T1
  const bad = baseProof({ verification: { tier: "T1", gates: [{ id: "G1", pass: false }, { id: "G4", pass: true }] } });
  assert.equal(deriveTier(bad, { signatureValid: true }).tier, "T1");
  assert.equal(tierAtLeast("T3", "T2"), true);
  assert.equal(tierAtLeast("T2", "T3"), false);
});
