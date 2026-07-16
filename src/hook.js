// skillproof — skill-load hook (the adoption beachhead).
//
// Wired as a Claude Code PreToolUse hook on skill invocation, `skillproof hook`
// enforces verify-then-install in the one harness we control: when the agent is
// about to load a skill, gate it and refuse anything below the required tier.
//
// Fail-safe and advisory-first, matching the family: ANY resolution/parse error
// exits 0 and never wedges a session. A resolvable skill that fails the gate
// only BLOCKS in enforce mode (SKILLPROOF_ENFORCE=1); advisory mode warns and
// lets it through, so a team can turn it on gradually.

import { existsSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { gate } from "./proof.js";

// resolveSkillDir(payload, opts) → the skill directory the hook refers to, or
// null. Harness-agnostic best-effort over the common payload shapes.
export function resolveSkillDir(payload, opts = {}) {
  const ti = (payload && payload.tool_input) || {};
  const cand =
    (payload && (payload.skill_dir || payload.skill_path)) ||
    ti.skill_dir ||
    ti.path ||
    (opts.skillsDir && (ti.skill || (payload && payload.skill)) ? join(opts.skillsDir, ti.skill || payload.skill) : null);
  if (!cand || typeof cand !== "string") return null;
  const abs = isAbsolute(cand) ? cand : join((payload && payload.cwd) || process.cwd(), cand);
  return existsSync(abs) ? abs : null;
}

// runHook(payload, opts) → { allow, block, reason, tier, skill, mode }.
export function runHook(payload, opts = {}) {
  const mode = opts.enforce ? "enforce" : "advisory";
  const minTier = opts.minTier || "T2";

  let dir;
  try {
    dir = resolveSkillDir(payload, opts);
  } catch {
    return { allow: true, block: false, reason: "could not resolve skill (fail-open)", mode };
  }
  if (!dir) return { allow: true, block: false, reason: "no skill directory in payload (fail-open)", mode };

  let g;
  try {
    g = gate(dir, { minTier, key: opts.key });
  } catch (e) {
    return { allow: true, block: false, reason: `gate error: ${e.message} (fail-open)`, mode, skill: dir };
  }

  if (g.allow) {
    return { allow: true, block: false, reason: `tier ${g.tier} meets ${minTier}`, tier: g.tier, skill: dir, mode };
  }
  const reason = `skill at ${dir} is tier ${g.tier}, below required ${minTier} (${g.reasons.join("; ")})`;
  return { allow: mode !== "enforce", block: mode === "enforce", reason, tier: g.tier, skill: dir, mode };
}
