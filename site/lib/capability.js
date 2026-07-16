// skillproof — minimal capability matching (self-contained, zero-dep).
//
// The G4 conformance check needs one question answered: is a capability the
// skill's scripts APPEAR to exercise covered by a capability the author
// DECLARED? Two axes, mirroring the family's capability vocabulary:
//   - action  — dotted hierarchy (`fs` ⊇ `fs.write`), `*` at the top.
//   - resource — a glob/pattern; `*` means "any".
// Deliberately small: skillproof does not re-implement a full authorization
// engine, only the containment test G4 needs.

// actionImplies(granted, requested) → does holding `granted` authorize
// `requested`? `*` implies all; equal implies; a granted action implies a
// requested one iff it is a dotted PREFIX (`fs` ⇒ `fs.write`, never the reverse).
export function actionImplies(granted, requested) {
  if (granted === "*") return true;
  if (typeof granted !== "string" || typeof requested !== "string") return false;
  if (granted === requested) return true;
  const g = granted.split(".");
  const r = requested.split(".");
  if (g.length > r.length) return false;
  for (let i = 0; i < g.length; i++) if (g[i] !== r[i]) return false;
  return true;
}

// A glob pattern → RegExp: `**` = any run (incl. `/`), `*` = any run except `/`.
function globToRegExp(pattern) {
  let re = "^";
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === "*") {
      if (pattern[i + 1] === "*") { re += ".*"; i++; }
      else re += "[^/]*";
    } else if (".+?^${}()|[]\\".includes(c)) {
      re += "\\" + c;
    } else {
      re += c;
    }
  }
  return new RegExp(re + "$");
}

// resourceMatches(pattern, resource) → does a declared `pattern` cover a concrete
// `resource`? `*` covers anything. An OBSERVED resource of `*` (unknown/unbounded
// scope from static analysis) is covered ONLY by a declared `*` — so a script
// that reaches an undetermined scope fails against narrow declared caps.
export function resourceMatches(pattern, resource) {
  if (pattern === "*") return true;
  if (typeof pattern !== "string" || typeof resource !== "string") return false;
  if (resource === "*") return false; // unbounded observed scope, non-`*` pattern
  const globLike = (s) => s.includes("*") || s.includes("/");
  if (globLike(pattern)) return globToRegExp(pattern).test(resource);
  return pattern === resource;
}

// capabilitiesCover(declared, observed) → is the observed `{action, resource}`
// authorized by some declared capability?
export function capabilitiesCover(declared, observed) {
  if (!Array.isArray(declared)) return false;
  return declared.some(
    (cap) =>
      cap && actionImplies(cap.action, observed.action) && resourceMatches(cap.resource, observed.resource)
  );
}
