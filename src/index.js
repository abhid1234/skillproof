// skillproof — public API.
//
// The open trust manifest for AI-agent skills: a portable, signed record that
// binds a skill to its provenance, its least-privilege capability scope, and the
// verification gates it passed — so trust survives crossing a platform boundary.

export { canonicalize, computeId, sha256Hex, skillContentHash, listSkillFiles } from "./hash.js";
export { generateKeypair, signHmac, signAsym, verifySignature } from "./sign.js";
export { actionImplies, resourceMatches, capabilitiesCover } from "./capability.js";
export { runG1, runG4, observeCapabilities } from "./gates.js";
export { validateProof, validateCapability, gatePassed, SKILLPROOF_VERSION, TIERS, GATE_IDS } from "./schema.js";
export { deriveTier, tierAtLeast } from "./tier.js";
export { attest, verify, gate, writeProof, loadProof, readSkillMeta } from "./proof.js";
export { audit } from "./audit.js";
export { runHook, resolveSkillDir } from "./hook.js";
