// skillproof — proof-record schema + validators.
//
// Pure, zero-dependency. `validateProof` never throws: it returns
// `{ valid, errors }` and collects every violation so a caller can fix them in
// one pass. A proof is JSON data (no undefined/function/Date/cycle) so it hashes
// and round-trips deterministically.

export const SKILLPROOF_VERSION = 1;
export const TIERS = ["T1", "T2", "T3", "T4"];
export const GATE_IDS = ["G1", "G2", "G3", "G4"];

const SHA256 = /^sha256:[0-9a-f]{64}$/;
const DOTTED_ACTION = /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/;
const SIG = /^(hmac:[0-9a-f]{64}|ed25519:[0-9a-f]{128})$/;

function err(path, code, message) {
  return { path, code, message };
}
function isPlainObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function isNonEmptyString(v) {
  return typeof v === "string" && v.trim().length > 0;
}

// The first value that would not survive a JSON round-trip, or null. Cycle-safe.
function firstNonJson(value, path, seen) {
  const t = typeof value;
  if (value === null || t === "string" || t === "boolean") return null;
  if (t === "number") return Number.isFinite(value) ? null : { path, msg: "a non-finite number" };
  if (t === "undefined" || t === "bigint" || t === "function" || t === "symbol") return { path, msg: `a ${t}` };
  if (Array.isArray(value)) {
    if (seen.has(value)) return { path, msg: "a cycle" };
    seen.add(value);
    for (let i = 0; i < value.length; i++) {
      const r = firstNonJson(value[i], `${path}[${i}]`, seen);
      if (r) return r;
    }
    seen.delete(value);
    return null;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return { path, msg: `a non-plain object` };
  if (seen.has(value)) return { path, msg: "a cycle" };
  seen.add(value);
  for (const k of Object.keys(value)) {
    const r = firstNonJson(value[k], path ? `${path}.${k}` : k, seen);
    if (r) return r;
  }
  seen.delete(value);
  return null;
}

// validateCapability(cap, prefix) → { valid, errors }.
export function validateCapability(cap, prefix = "") {
  const errors = [];
  if (!isPlainObject(cap)) {
    return { valid: false, errors: [err(prefix.replace(/\.$/, ""), "NOT_OBJECT", "capability must be an object")] };
  }
  if (!("action" in cap)) errors.push(err(prefix + "action", "MISSING_FIELD", "action is required"));
  else if (typeof cap.action !== "string" || !(cap.action === "*" || DOTTED_ACTION.test(cap.action)))
    errors.push(err(prefix + "action", "INVALID_ACTION", "action must be dotted lowercase segments or *"));
  if (!("resource" in cap)) errors.push(err(prefix + "resource", "MISSING_FIELD", "resource is required"));
  else if (!isNonEmptyString(cap.resource))
    errors.push(err(prefix + "resource", "EMPTY_STRING", "resource must be a non-empty string"));
  return { valid: errors.length === 0, errors };
}

// validateProof(proof) → { valid, errors }.
export function validateProof(proof) {
  if (!isPlainObject(proof)) {
    return { valid: false, errors: [err("", "NOT_OBJECT", "proof must be a JSON object")] };
  }
  const errors = [];

  const nonJson = firstNonJson(proof, "", new Set());
  if (nonJson) errors.push(err(nonJson.path, "NOT_JSON", `value must be JSON-serializable, found ${nonJson.msg}`));

  if (proof.skillproof_version !== SKILLPROOF_VERSION)
    errors.push(err("skillproof_version", "INVALID_VERSION", `skillproof_version must be ${SKILLPROOF_VERSION}`));

  if ("id" in proof && !(typeof proof.id === "string" && SHA256.test(proof.id)))
    errors.push(err("id", "INVALID_SHA256", "id must be sha256:<64 hex>"));

  // skill { name, content_hash, version }
  if (!isPlainObject(proof.skill)) {
    errors.push(err("skill", "MISSING_FIELD", "skill is required"));
  } else {
    if (!isNonEmptyString(proof.skill.name)) errors.push(err("skill.name", "EMPTY_STRING", "skill.name must be a non-empty string"));
    if (!(typeof proof.skill.content_hash === "string" && SHA256.test(proof.skill.content_hash)))
      errors.push(err("skill.content_hash", "INVALID_SHA256", "skill.content_hash must be sha256:<64 hex>"));
    if (!Number.isInteger(proof.skill.version) || proof.skill.version < 1)
      errors.push(err("skill.version", "INVALID_INTEGER", "skill.version must be an integer >= 1"));
  }

  // capabilities []
  if (!Array.isArray(proof.capabilities)) {
    errors.push(err("capabilities", "NOT_ARRAY", "capabilities must be an array"));
  } else {
    proof.capabilities.forEach((c, i) => {
      for (const e of validateCapability(c, `capabilities[${i}].`).errors) errors.push(e);
    });
  }

  // verification { tier, gates[] }
  if (!isPlainObject(proof.verification)) {
    errors.push(err("verification", "MISSING_FIELD", "verification is required"));
  } else {
    if (!TIERS.includes(proof.verification.tier))
      errors.push(err("verification.tier", "INVALID_ENUM", `tier must be one of ${TIERS.join(", ")}`));
    if (!Array.isArray(proof.verification.gates)) {
      errors.push(err("verification.gates", "NOT_ARRAY", "verification.gates must be an array"));
    } else {
      proof.verification.gates.forEach((g, i) => {
        if (!isPlainObject(g) || !GATE_IDS.includes(g.id))
          errors.push(err(`verification.gates[${i}].id`, "INVALID_ENUM", `gate id must be one of ${GATE_IDS.join(", ")}`));
        else if (typeof g.pass !== "boolean")
          errors.push(err(`verification.gates[${i}].pass`, "WRONG_TYPE", "gate.pass must be a boolean"));
      });
    }
  }

  if ("signature" in proof && !(typeof proof.signature === "string" && SIG.test(proof.signature)))
    errors.push(err("signature", "INVALID_SIGNATURE", "signature must be hmac:<64 hex> or ed25519:<128 hex>"));

  return { valid: errors.length === 0, errors };
}

// gatePassed(proof, id) → did the proof record gate `id` as passing?
export function gatePassed(proof, id) {
  const gates = proof && proof.verification && proof.verification.gates;
  return Array.isArray(gates) && gates.some((g) => g && g.id === id && g.pass === true);
}
