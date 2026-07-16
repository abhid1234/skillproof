// skillproof — deterministic trust-tier derivation (T1–T4).
//
// Tier is a PURE function of `(signed?, gates passed, capabilities)` so a tier
// means the same thing in every catalog. Mirrors the governance survey's tiers.
// `signed` here means a signature is PRESENT; `verify` separately confirms it is
// VALID and downgrades to unsigned if not.
//
//   T1  any parseable proof                         → instructions only
//   T2  signed AND G1 pass                          → limited tools, no scripts
//   T3  signed, G1 + G4 pass, capabilities declared → scripts within caps
//   T4  T3 AND a passing G2 AND G3 verdict          → full, incl. network in caps

import { gatePassed, TIERS } from "./schema.js";

const TIER_MEANING = {
  T1: "instructions only; no scripts",
  T2: "limited tools; no script execution",
  T3: "scripts permitted within declared capabilities; monitored",
  T4: "full access, incl. network, within declared capabilities",
};

// deriveTier(proof, { signatureValid } = {}) → { tier, reasons }.
// `signatureValid` (default: mirror presence) lets `verify` force-downgrade a
// proof whose signature is present but does NOT verify.
export function deriveTier(proof, opts = {}) {
  const signed = opts.signatureValid !== undefined ? opts.signatureValid : typeof (proof && proof.signature) === "string";
  const caps = proof && Array.isArray(proof.capabilities) ? proof.capabilities : [];
  const g1 = gatePassed(proof, "G1");
  const g4 = gatePassed(proof, "G4");
  const g2 = gatePassed(proof, "G2");
  const g3 = gatePassed(proof, "G3");

  const reasons = [];
  let tier = "T1";
  reasons.push("T1: proof is parseable");

  if (signed && g1) {
    tier = "T2";
    reasons.push("T2: signed and G1 (static safety) passed");
    if (g4 && caps.length > 0) {
      tier = "T3";
      reasons.push("T3: G4 (capability conformance) passed with declared capabilities");
      if (g2 && g3) {
        tier = "T4";
        reasons.push("T4: external G2 (intent) and G3 (sandbox) verdicts passed");
      }
    }
  } else {
    if (!signed) reasons.push("capped at T1: unsigned (or signature did not verify)");
    else if (!g1) reasons.push("capped at T1: G1 static safety did not pass");
  }

  return { tier, reasons, meaning: TIER_MEANING[tier] };
}

// tierAtLeast(a, b) → is tier `a` >= tier `b`?
export function tierAtLeast(a, b) {
  return TIERS.indexOf(a) >= TIERS.indexOf(b);
}
