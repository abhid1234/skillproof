# skillproof format spec (v0.1 draft)

A **proof** is one JSON document, `skill.proof.json`, that lives beside a skill
and attests its trust. It is content-addressed: it binds to an exact skill by
hash, so any edit to the skill voids the proof.

## 1. The record

```jsonc
{
  "skillproof_version": 1,
  "id": "sha256:…",                 // content hash of this proof (its own `id`
                                    //   and `signature` excluded from the preimage)
  "skill": {
    "name": "pdf-fill",             // from the skill's SKILL.md frontmatter
    "content_hash": "sha256:…",     // hash of the skill's canonical bytes (below)
    "version": 3                    // monotone integer; replay guard
  },
  "provenance": {
    "signer": "abhi-ed25519",       // key id in the verifier's trust root (not managed here)
    "source": "github:abhid1234/skills@a1b2c3",   // where it came from (optional)
    "derived_from": [               // OPTIONAL — for a LEARNED skill: the episodes it
      "provenant:3b0b760…"          //   was distilled from (provenant attestation ids)
    ]
  },
  "capabilities": [                 // least-privilege scope, capgrant's exact vocabulary
    { "action": "fs.read",  "resource": "*.pdf" },
    { "action": "fs.write", "resource": "out/**" }
  ],
  "verification": {
    "tier": "T3",                   // derived, deterministic (§4)
    "gates": [
      { "id": "G1", "pass": true,  "method": "static-scan",   "evidence": "0 findings",       "at": "2026-07-15T09:00:00Z" },
      { "id": "G4", "pass": true,  "method": "cap-conformance","evidence": "audit: in-scope",  "at": "2026-07-15T09:00:00Z" }
      // G2 (intent) / G3 (sandbox) MAY be present if an external verdict was supplied
    ],
    "verifier": "skillproof@0.1"
  },
  "label": null,                    // OPTIONAL org classification ⟨rank,compartments,releasability⟩
  "signature": "ed25519:…"          // detached, over the canonical preimage (§5)
}
```

Required: `skillproof_version`, `id`, `skill`, `capabilities`, `verification`.
`provenance`, `label`, `signature` are optional (an unsigned proof is valid but
can only ever reach tier **T1**).

## 2. Skill content hash

`skill.content_hash` = sha256 over the skill's files in a canonical order:
each file as `"<relpath>\0<bytes>"`, files sorted by `relpath`, concatenated.
`SKILL.md` and every bundled script/resource are included; the proof file itself
is excluded. This is the same content-addressing pattern the rest of the family
uses — edit the skill, the hash (and every proof over it) changes.

## 3. Verification gates

Mirrors the [governance survey](https://arxiv.org/html/2602.12430)'s G1–G4.
skillproof runs the two it can prove with zero dependencies; it **records** (does
not run) the two that need an LLM or a sandbox.

| Gate | Checks | skillproof runs it? |
|------|--------|---------------------|
| **G1** static | scripts for injection, `curl\|sh`, secret exfil, path traversal, network reach undeclared in `capabilities` | **yes** — pattern scan |
| **G2** intent | does behavior match the declared `description`/`capabilities`? | **no** — records an external classifier verdict |
| **G3** sandbox | run scripts, observe real side-effects | **no** — records an external sandbox verdict |
| **G4** conformance | observed side-effects ⊆ declared `capabilities` | **yes** — reuses capgrant's audit |

A gate result is `{ id, pass, method, evidence, at }`. Absent gates are treated
as "not attempted" (they cap the tier), never as "passed."

## 4. Trust tiers (deterministic)

Tier is a pure function of `(signed?, gates_passed, provenance)`, mirroring the
survey's T1–T4. A consumer MAY apply its own permission mapping, but skillproof
ships this default so a tier means the same thing everywhere:

| Tier | Requires | Default permission |
|------|----------|--------------------|
| **T1** | anything parseable | instructions only; no scripts |
| **T2** | signed **and** G1 pass | limited tools; still no scripts |
| **T3** | signed, G1 + G4 pass, `capabilities` non-empty | scripts within declared caps; monitored |
| **T4** | T3 **and** a passing G2 **and** G3 verdict | full, incl. network within caps |

`tier = deriveTier(proof)` is exported and total; it never throws.

## 5. Canonicalization & signature

- Canonical preimage = deterministic JSON (sorted keys, no incidental
  whitespace, recursive) over the record **excluding `id` and `signature`** —
  identical to provenant/capgrant, so a signature is stable whether or not it is
  attached, and `id` = sha256(preimage).
- `signature` is detached: HMAC-sha256 (`hmac:…`) for closed loops, or ed25519
  (`ed25519:…`) for open verification. skillproof verifies a supplied signature;
  it does **not** distribute keys.
- Non-JSON values (undefined, functions, Date, cycles, non-finite numbers) are
  rejected before hashing — a proof is JSON data.

## 6. The biconditional audit (`skillproof audit`)

Given a proof and a run log of `{request → decide → execute → audit}` records
(the [Trust Schema](https://arxiv.org/html/2605.00424)'s 1-to-1 criterion), check
that the run's observed side-effects match its approved-and-executed set exactly.
Reports gate-bypass, audit-forgery, approved-but-failed, and wrong-target. This
is the runtime counterpart of the static proof — it confirms the skill *behaved*
inside the envelope it *claimed*.

## 7. CLI

```bash
skillproof attest <skill-dir> [--sign hmac|ed25519 --key …]   # hash + bind provenance + caps + sign
skillproof verify <skill-dir>                                 # run G1 + G4, record gates, derive tier
skillproof gate   <skill-dir> --min-tier T3                   # refuse missing/tampered/under-tier/over-scoped (exit 2)
skillproof audit  <proof> <run-log.jsonl>                     # biconditional side-effect check
skillproof tier   <proof>                                     # print the derived tier + why
```

`gate` is the beachhead: wire it as a Claude Code skill-load hook so the one
harness we control enforces verify-then-install, dogfooding the format end-to-end.

## 8. Non-goals (see vision.md)
Not a sandbox, not a PKI, not an LLM classifier, not a catalog. skillproof is the
portable record those systems emit and read.
