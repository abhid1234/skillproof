// skillproof — the verbs: attest (author) / verify (consumer) / gate (install).
//
// attest  — the AUTHOR runs the local gates, binds provenance + declared caps,
//           derives the tier, and (optionally) signs → a complete proof.
// verify  — the CONSUMER checks a proof AGAINST the actual skill: recompute the
//           content hash, re-run G1 + G4 and confirm they reproduce the recorded
//           result, verify the signature, and re-derive the tier live.
// gate    — verify + "is this good enough to install?" (min-tier + integrity).

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { computeId, skillContentHash, listSkillFiles } from "./hash.js";
import { signHmac, signAsym, verifySignature } from "./sign.js";
import { runG1, runG4 } from "./gates.js";
import { validateProof, SKILLPROOF_VERSION } from "./schema.js";
import { deriveTier, tierAtLeast } from "./tier.js";

const TEXT_EXT = /\.(sh|bash|zsh|js|mjs|cjs|ts|py|rb|pl|ps1|md|txt)$/i;
const PROOF_FILE = "skill.proof.json";

// Read the scan-relevant files (script/text) as { rel, text }.
function loadScanFiles(dir) {
  return listSkillFiles(dir)
    .filter((f) => TEXT_EXT.test(f.rel))
    .map((f) => ({ rel: f.rel, text: readFileSync(f.abs, "utf8") }));
}

// Minimal SKILL.md frontmatter reader: name, version, description. Falls back to
// the directory name if there is no SKILL.md (name is still required downstream).
export function readSkillMeta(dir) {
  const p = join(dir, "SKILL.md");
  const meta = { name: basename(dir), version: 1 };
  if (!existsSync(p)) return meta;
  const text = readFileSync(p, "utf8");
  const lines = text.split("\n");
  if (lines[0].trim() !== "---") return meta;
  for (let i = 1; i < lines.length && lines[i].trim() !== "---"; i++) {
    const c = lines[i].indexOf(":");
    if (c === -1) continue;
    const key = lines[i].slice(0, c).trim();
    const val = lines[i].slice(c + 1).trim();
    if (key === "name" && val) meta.name = val;
    else if (key === "description" && val) meta.description = val;
    else if (key === "version" && /^\d+$/.test(val)) meta.version = Number(val);
  }
  return meta;
}

function gateRecord(id, pass, method, evidence, at) {
  return { id, pass, method, evidence, at };
}

// attest(dir, opts) → a complete proof record.
//   opts.capabilities   — declared least-privilege scope (array of {action,resource})
//   opts.signer/source  — provenance
//   opts.derived_from   — provenant attestation ids a LEARNED skill was distilled from
//   opts.gates          — external G2/G3 verdicts to fold in (each {id,pass,...})
//   opts.sign           — { scheme: "hmac"|"ed25519", key } to sign the proof
//   opts.at             — ISO timestamp (injectable for determinism)
export function attest(dir, opts = {}) {
  const meta = readSkillMeta(dir);
  const files = loadScanFiles(dir);
  const capabilities = Array.isArray(opts.capabilities) ? opts.capabilities : [];
  const at = opts.at || new Date().toISOString();

  const g1 = runG1(files);
  const g4 = runG4(files, capabilities);
  const gates = [
    gateRecord("G1", g1.pass, "static-scan", g1.pass ? "0 findings" : g1.findings.map((f) => `${f.code}@${f.file}`).join("; "), at),
    gateRecord("G4", g4.pass, "cap-conformance", g4.pass ? `observed ${g4.observed.length} cap(s), all declared` : `undeclared: ${g4.undeclared.map((u) => u.action).join(", ")}`, at),
  ];
  // External G2/G3 verdicts (bring-your-own classifier/sandbox), if supplied.
  for (const g of Array.isArray(opts.gates) ? opts.gates : []) {
    if (g && (g.id === "G2" || g.id === "G3")) gates.push(gateRecord(g.id, g.pass === true, g.method || "external", g.evidence || "", g.at || at));
  }

  const provenance = {};
  if (opts.signer) provenance.signer = opts.signer;
  if (opts.source) provenance.source = opts.source;
  if (Array.isArray(opts.derived_from) && opts.derived_from.length) provenance.derived_from = opts.derived_from;

  const willSign = !!(opts.sign && opts.sign.key);
  const record = {
    skillproof_version: SKILLPROOF_VERSION,
    skill: { name: meta.name, content_hash: skillContentHash(dir), version: meta.version },
    ...(Object.keys(provenance).length ? { provenance } : {}),
    capabilities,
    verification: { tier: "T1", gates, verifier: "skillproof@0.1" },
  };
  record.verification.tier = deriveTier(record, { signatureValid: willSign }).tier;
  record.id = computeId(record);
  if (willSign) {
    record.signature = opts.sign.scheme === "ed25519" ? signAsym(record, opts.sign.key) : signHmac(record, opts.sign.key);
  }
  return record;
}

// writeProof(dir, proof) → writes skill.proof.json into the skill dir.
export function writeProof(dir, proof) {
  writeFileSync(join(dir, PROOF_FILE), JSON.stringify(proof, null, 2) + "\n");
  return join(dir, PROOF_FILE);
}

// loadProof(dir) → the parsed proof, or throws a clear error.
export function loadProof(dir) {
  const p = join(dir, PROOF_FILE);
  if (!existsSync(p)) throw new Error(`skillproof: no ${PROOF_FILE} in ${dir}`);
  return JSON.parse(readFileSync(p, "utf8"));
}

// verify(dir, opts) → { valid, tier, checks, errors, proof }.
//   opts.key — the secret (hmac) or public-key PEM (ed25519) to verify a signature
export function verify(dir, opts = {}) {
  let proof;
  try {
    proof = loadProof(dir);
  } catch (e) {
    return { valid: false, tier: "T1", checks: [], errors: [{ path: "", code: "NO_PROOF", message: e.message }], proof: null };
  }

  const structural = validateProof(proof);
  const checks = [];
  const errors = [...structural.errors];

  // 1. Integrity: the recorded content hash must match the skill on disk.
  const actualHash = skillContentHash(dir);
  const integrityOk = proof.skill && proof.skill.content_hash === actualHash;
  checks.push({ id: "integrity", pass: integrityOk, detail: integrityOk ? "content hash matches" : "content hash MISMATCH — the skill was modified after attestation" });

  // 2. Reproduce the local gates: recorded G1/G4 must match a fresh run.
  const files = loadScanFiles(dir);
  const g1 = runG1(files);
  const g4 = runG4(files, Array.isArray(proof.capabilities) ? proof.capabilities : []);
  const recG1 = (proof.verification?.gates || []).find((g) => g.id === "G1");
  const recG4 = (proof.verification?.gates || []).find((g) => g.id === "G4");
  const g1Ok = !!recG1 && recG1.pass === g1.pass;
  const g4Ok = !!recG4 && recG4.pass === g4.pass;
  checks.push({ id: "G1-reproduces", pass: g1Ok, detail: g1Ok ? `static scan reproduces (pass=${g1.pass})` : "recorded G1 does not reproduce locally" });
  checks.push({ id: "G4-reproduces", pass: g4Ok, detail: g4Ok ? `capability conformance reproduces (pass=${g4.pass})` : "recorded G4 does not reproduce locally" });

  // 3. Signature.
  let signatureValid;
  if (typeof proof.signature === "string") {
    if (opts.key === undefined) {
      signatureValid = false;
      checks.push({ id: "signature", pass: false, detail: "signature present but no key supplied to verify it" });
    } else {
      signatureValid = verifySignature(proof, opts.key);
      checks.push({ id: "signature", pass: signatureValid, detail: signatureValid ? "signature verifies" : "signature does NOT verify" });
    }
  } else {
    signatureValid = false;
    checks.push({ id: "signature", pass: false, detail: "unsigned (caps at T1)" });
  }

  const { tier, reasons, meaning } = deriveTier(proof, { signatureValid });
  const valid = structural.valid && integrityOk && g1Ok && g4Ok;
  return { valid, tier, meaning, reasons, checks, errors, proof };
}

// gate(dir, opts) → { allow, tier, minTier, reasons, verify }.
//   opts.minTier — required minimum tier (default "T2"); opts.key as in verify().
export function gate(dir, opts = {}) {
  const minTier = opts.minTier || "T2";
  const v = verify(dir, opts);
  const reasons = [];
  if (!v.valid) reasons.push("proof is invalid, tampered, or does not reproduce");
  if (!tierAtLeast(v.tier, minTier)) reasons.push(`tier ${v.tier} is below the required ${minTier}`);
  const allow = v.valid && tierAtLeast(v.tier, minTier);
  if (allow) reasons.push(`tier ${v.tier} meets the required ${minTier}`);
  return { allow, tier: v.tier, minTier, reasons, verify: v };
}
