// skillproof playground — attest / verify / gate over in-memory files, running
// the SAME gates, tier logic, schema, and audit as the Node core.
import { runG1, runG4 } from "./gates.js";
import { deriveTier, tierAtLeast } from "./tier.js";
import { validateProof } from "./schema.js";
import { computeId, skillContentHashFromFiles } from "./hash-browser.js";
import { signHmac, verifySignature } from "./sign-browser.js";

// Parse `name`/`version` from a SKILL.md's frontmatter (files: [{rel,text}]).
function skillMeta(files) {
  const md = files.find((f) => /(^|\/)SKILL\.md$/i.test(f.rel));
  const meta = { name: "skill", version: 1 };
  if (!md) return meta;
  const lines = md.text.split("\n");
  if (lines[0].trim() !== "---") return meta;
  for (let i = 1; i < lines.length && lines[i].trim() !== "---"; i++) {
    const c = lines[i].indexOf(":");
    if (c === -1) continue;
    const k = lines[i].slice(0, c).trim(), v = lines[i].slice(c + 1).trim();
    if (k === "name" && v) meta.name = v;
    else if (k === "version" && /^\d+$/.test(v)) meta.version = Number(v);
  }
  return meta;
}

export async function attest(files, opts = {}) {
  const capabilities = Array.isArray(opts.capabilities) ? opts.capabilities : [];
  const at = opts.at || "2026-07-15T00:00:00Z";
  const g1 = runG1(files);
  const g4 = runG4(files, capabilities);
  const gates = [
    { id: "G1", pass: g1.pass, method: "static-scan", evidence: g1.pass ? "0 findings" : g1.findings.map((f) => `${f.code}@${f.file}`).join("; "), at },
    { id: "G4", pass: g4.pass, method: "cap-conformance", evidence: g4.pass ? `observed ${g4.observed.length} cap(s), all declared` : `undeclared: ${g4.undeclared.map((u) => u.action).join(", ")}`, at },
  ];
  for (const gg of Array.isArray(opts.gates) ? opts.gates : []) {
    if (gg && (gg.id === "G2" || gg.id === "G3")) gates.push({ id: gg.id, pass: gg.pass === true, method: gg.method || "external", evidence: gg.evidence || "", at });
  }
  const meta = skillMeta(files);
  const willSign = !!(opts.sign && opts.sign.key);
  const record = {
    skillproof_version: 1,
    skill: { name: meta.name, content_hash: await skillContentHashFromFiles(files), version: meta.version },
    ...(opts.signer ? { provenance: { signer: opts.signer } } : {}),
    capabilities,
    verification: { tier: "T1", gates, verifier: "skillproof@0.2(web)" },
  };
  record.verification.tier = deriveTier(record, { signatureValid: willSign }).tier;
  record.id = await computeId(record);
  if (willSign) record.signature = await signHmac(record, opts.sign.key);
  return record;
}

export async function verify(files, proof, opts = {}) {
  const structural = validateProof(proof);
  const checks = [];
  const actualHash = await skillContentHashFromFiles(files);
  const integrityOk = proof.skill && proof.skill.content_hash === actualHash;
  checks.push({ id: "integrity", pass: integrityOk, detail: integrityOk ? "content hash matches" : "content hash MISMATCH — the skill was modified after attestation" });

  const g1 = runG1(files);
  const g4 = runG4(files, Array.isArray(proof.capabilities) ? proof.capabilities : []);
  const recG1 = (proof.verification?.gates || []).find((g) => g.id === "G1");
  const recG4 = (proof.verification?.gates || []).find((g) => g.id === "G4");
  const g1Ok = !!recG1 && recG1.pass === g1.pass;
  const g4Ok = !!recG4 && recG4.pass === g4.pass;
  checks.push({ id: "G1-reproduces", pass: g1Ok, detail: `static scan reproduces (pass=${g1.pass})` });
  checks.push({ id: "G4-reproduces", pass: g4Ok, detail: `capability conformance reproduces (pass=${g4.pass})` });

  let signatureValid = false;
  if (typeof proof.signature === "string") {
    signatureValid = opts.key !== undefined ? await verifySignature(proof, opts.key) : false;
    checks.push({ id: "signature", pass: signatureValid, detail: opts.key === undefined ? "signature present but no key supplied" : signatureValid ? "signature verifies" : "signature does NOT verify" });
  } else {
    checks.push({ id: "signature", pass: false, detail: "unsigned (caps at T1)" });
  }

  const { tier, reasons, meaning } = deriveTier(proof, { signatureValid });
  const valid = structural.valid && integrityOk && g1Ok && g4Ok;
  return { valid, tier, meaning, reasons, checks, errors: structural.errors };
}

export async function gate(files, proof, opts = {}) {
  const minTier = opts.minTier || "T2";
  const v = await verify(files, proof, opts);
  const allow = v.valid && tierAtLeast(v.tier, minTier);
  return { allow, tier: v.tier, minTier, verify: v };
}

export { runG1, runG4 } from "./gates.js";
export { deriveTier, tierAtLeast } from "./tier.js";
export { audit } from "./audit.js";
