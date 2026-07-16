// skillproof — content-hash + canonicalization primitives.
//
// A proof is content-addressed twice over: `skill.content_hash` fingerprints the
// skill's files, and the proof's own `id` is the hash of the proof record. Both
// use the same zero-dependency sha256. `canonicalize` is the stable hash/HMAC
// pre-image (sorted keys, JSON-normalized, `id` AND `signature` excluded) shared
// with the rest of the family, so a signature is stable whether or not it is
// attached and any edit to the skill or the proof changes the digest.

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

// canonicalize(record) → deterministic JSON string over the record EXCLUDING its
// own `id` and `signature`. JSON-normalized first so the pre-image matches
// exactly what a store would round-trip (a nested `undefined`/Date would
// otherwise perturb the digest).
export function canonicalize(record) {
  const { id: _id, signature: _sig, ...rest } = record;
  return stableStringify(JSON.parse(JSON.stringify(rest)));
}

function stableStringify(value) {
  if (Array.isArray(value)) {
    return "[" + value.map(stableStringify).join(",") + "]";
  }
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + stableStringify(value[k])).join(",") + "}";
  }
  return JSON.stringify(value);
}

// computeId(record) → "sha256:<hex>" of the record's canonical pre-image.
export function computeId(record) {
  return "sha256:" + createHash("sha256").update(canonicalize(record)).digest("hex");
}

// sha256Hex(bytes|string) → the bare hex digest.
export function sha256Hex(content) {
  return createHash("sha256").update(content).digest("hex");
}

// Files that are never part of a skill's content fingerprint.
const IGNORE_DIRS = new Set([".git", "node_modules"]);
const IGNORE_FILES = new Set(["skill.proof.json"]);

// listSkillFiles(dir) → repo-relative paths of every file under `dir`, sorted,
// excluding VCS/deps and the proof file itself. POSIX-normalized separators so
// the hash is identical across platforms.
export function listSkillFiles(dir) {
  const out = [];
  const walk = (abs) => {
    for (const name of readdirSync(abs).sort()) {
      if (IGNORE_DIRS.has(name)) continue;
      const p = join(abs, name);
      const st = statSync(p);
      if (st.isDirectory()) walk(p);
      else if (st.isFile() && !IGNORE_FILES.has(name)) out.push(p);
    }
  };
  walk(dir);
  return out
    .map((p) => ({ rel: relative(dir, p).split(sep).join("/"), abs: p }))
    .filter((f) => !IGNORE_FILES.has(f.rel))
    .sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
}

// skillContentHash(dir) → "sha256:<hex>" over the skill's files in canonical
// order: each file as `"<relpath>\0<bytes>"`, sorted by relpath, concatenated.
// Edit any file (or rename one) and the hash — and every proof over it — changes.
export function skillContentHash(dir) {
  const h = createHash("sha256");
  for (const f of listSkillFiles(dir)) {
    h.update(f.rel);
    h.update("\0");
    h.update(readFileSync(f.abs));
    h.update("\0");
  }
  return "sha256:" + h.digest("hex");
}
