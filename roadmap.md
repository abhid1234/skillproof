# skillproof — roadmap

Advisory-first, zero-dependency, harness-neutral. Ship the smallest thing that
makes a skill's trust portable and checkable, then widen the evidence surface.

## v0.1 — the record + the two provable gates
- [ ] `SPEC.md` format frozen at `skillproof_version: 1`.
- [ ] `validateProof(proof)` — pure, non-throwing `{ valid, errors }`; JSON-data
      enforcement; content-hash + signature-shape checks.
- [ ] `skillContentHash(dir)` — canonical hash over SKILL.md + bundled files.
- [ ] `attest` — bind provenance + capability scope, sign (HMAC + ed25519),
      emit `skill.proof.json`.
- [ ] `verify` — run **G1** (static scan) + **G4** (capability conformance,
      reusing capgrant's audit), record gate results, verify integrity.
- [ ] `deriveTier(proof)` — the deterministic T1–T4 function.
- [ ] `gate --min-tier` — refuse missing/tampered/under-tier/over-scoped; exit 2.
- [ ] CLI + README + tests.

## v0.2 — the runtime half
- [ ] `audit` — the biconditional side-effect check against a run log.
- [ ] Claude Code **skill-load hook** (`skillproof hook`) — enforce
      verify-then-install in the harness we control; the adoption beachhead.
- [ ] Adapters to record **external** G2 (intent) / G3 (sandbox) verdicts from a
      bring-your-own classifier/sandbox into the evidence envelope.

## v0.3 — portability & provenance depth
- [ ] `derived_from` provenance for **learned** skills — cite the provenant
      attestations of the episodes a skill was distilled from (the
      continual-learning tie-in).
- [ ] Importers for existing catalogs' trust metadata (map into a proof), so a
      skill verified elsewhere arrives with its tier intact.
- [ ] Interactive playground: attest → tamper → gate refuses; over-scoped skill
      caught by G4; tier ladder T1→T4.

## Open questions (poke holes)
- Standalone vs. a `capgrant skills` module? (Lean: standalone — different
  lifecycle and audience: skill artifacts pre-load vs. agent grants at runtime.)
- Default tier→permission mapping: ship one, or leave entirely to the consumer?
- How much of G1's static-scan ruleset is worth maintaining zero-dep vs. deferring
  to an external scanner whose verdict we just record?
