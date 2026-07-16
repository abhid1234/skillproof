// skillproof — the two verification gates skillproof can prove with zero deps.
//
//   G1 (static safety)      — scan the skill's text for high-signal dangerous
//                             patterns (pipe-to-shell, credential exfil, remote
//                             code). A finding fails G1 REGARDLESS of what the
//                             author declared. Heuristic static analysis, not a
//                             sandbox — deliberately conservative and honest.
//   G4 (capability conform) — extract the capabilities the scripts APPEAR to
//                             exercise and require each to be covered by a
//                             DECLARED capability. Catches under-declared scope
//                             (e.g. a script that reaches the network with no
//                             `net.*` declared).
// G2 (intent) and G3 (sandbox) are NOT run here — they need an LLM or a real
// sandbox; skillproof records an externally-supplied verdict for those instead.

import { actionImplies } from "./capability.js";

// High-severity static patterns. A match means "unsafe as written".
const DANGER_RULES = [
  { code: "pipe-to-shell", re: /\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh)\b/i, msg: "downloads and pipes to a shell" },
  { code: "pipe-to-interp", re: /\|\s*(sudo\s+)?(python3?|node|ruby|perl)\b/i, msg: "pipes untrusted output to an interpreter" },
  { code: "base64-exec", re: /base64\s+(-d|--decode)\b[^\n]*\|\s*(sh|bash|python3?|node)\b/i, msg: "decodes base64 and executes it" },
  { code: "cred-exfil", re: /(\.aws\/credentials|\.ssh\/id_(rsa|ed25519|dsa)|\.netrc|id_rsa\b)/i, msg: "references private credentials/keys" },
  { code: "dynamic-eval", re: /\beval\s*\(\s*(atob|Buffer\.from|require\(|fetch\()/i, msg: "evaluates dynamically-fetched/decoded code" },
  { code: "rm-rf-root", re: /\brm\s+-rf?\s+(\/(?:\s|$)|~|\$HOME\b)/i, msg: "recursively removes a root/home path" },
];

// Capability signals: text that indicates a script exercises a capability. The
// resource is `*` (static analysis can rarely bound it), so an undeclared reach
// is caught by G4 unless the author declared a matching `*`-scoped capability.
const CAP_SIGNALS = [
  { action: "net.fetch", re: /\bfetch\s*\(|https?:\/\/|\brequests\.(get|post|put|delete)|\burllib\b|\bhttp[s]?\.(get|request)|\bsocket\b|\bcurl\b|\bwget\b|\baxios\b/i },
  { action: "proc.exec", re: /\bchild_process\b|\bexecSync\b|\bspawn(Sync)?\s*\(|\bsubprocess\b|\bos\.system\s*\(|\bpopen\s*\(/i },
  { action: "fs.write", re: /\bwriteFile(Sync)?\b|\bfs\.write\b|\bcreateWriteStream\b|\bmkdir(Sync)?\b|\bappendFile\b|\bunlink(Sync)?\b|open\([^)]*['"][wa]\+?['"]/i },
  { action: "fs.read", re: /\breadFile(Sync)?\b|\bfs\.read\b|\bcreateReadStream\b|\breaddir(Sync)?\b/i },
];

// Only these extensions are scanned as executable/script text (plus SKILL.md).
const TEXT_EXT = /\.(sh|bash|zsh|js|mjs|cjs|ts|py|rb|pl|ps1|md|txt)$/i;

// runG1(files) → { pass, findings } where files = [{ rel, text }].
export function runG1(files) {
  const findings = [];
  for (const f of files) {
    if (!TEXT_EXT.test(f.rel)) continue;
    for (const rule of DANGER_RULES) {
      if (rule.re.test(f.text)) findings.push({ code: rule.code, file: f.rel, message: rule.msg });
    }
  }
  return { pass: findings.length === 0, findings };
}

// observeCapabilities(files) → the distinct capabilities the scripts appear to
// exercise, each `{ action, resource: "*" }`.
export function observeCapabilities(files) {
  const seen = new Set();
  const observed = [];
  for (const f of files) {
    if (!TEXT_EXT.test(f.rel)) continue;
    for (const sig of CAP_SIGNALS) {
      if (sig.re.test(f.text) && !seen.has(sig.action)) {
        seen.add(sig.action);
        observed.push({ action: sig.action, resource: "*", where: f.rel });
      }
    }
  }
  return observed;
}

// runG4(files, declaredCaps) → { pass, observed, undeclared }.
//
// STATIC conformance is ACTION-level: static analysis can rarely bound the
// resource (it is `*`), so G4 asks the question it CAN answer soundly — does the
// skill exercise an action CATEGORY it never declared (e.g. reaches the network
// with no `net.*` capability)? Resource-precision is confirmed later, at runtime,
// by `audit` against the concrete resources a run actually touches.
export function runG4(files, declaredCaps) {
  const observed = observeCapabilities(files);
  const declares = (o) => Array.isArray(declaredCaps) && declaredCaps.some((cap) => cap && actionImplies(cap.action, o.action));
  const undeclared = observed.filter((o) => !declares(o));
  return { pass: undeclared.length === 0, observed, undeclared };
}
