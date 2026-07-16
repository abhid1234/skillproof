# skillproof — vision

## The gap
Agents are learning to improve without retraining: they distill reusable
**skills** from experience and share them through libraries. Anthropic's
`SKILL.md` format is an open standard; catalogs now hold hundreds of thousands
of skills. But a skill you download is code plus instructions that will run
inside your agent — and roughly **1 in 4 community skills carries a
vulnerability**. The ecosystem's answer is "verify, then install, then
constrain at runtime."

The problem is that **trust dies at every boundary.** A skill verified in one
catalog arrives in your harness as an unlabeled blob; you re-derive its safety
from scratch, or you don't and you "install and trust." Two 2026 papers propose
almost the same trust model — a signed manifest, graduated verification levels,
a least-privilege capability scope, a hash-chained audit that must match the
run's real side-effects — yet each ships it as a *runtime* or a *vendor catalog*.
The survey names the actual open problem out loud: **cross-platform skill
portability and capability-based permissions.**

What's missing is not another gate. It is the **neutral, portable record** that
lets a skill's trust travel with it — so "this skill was verified, here is its
provenance, here is exactly what it may touch, here is the evidence" survives the
trip from author to catalog to your agent, unchanged and checkable offline.

## The idea
skillproof is an open **trust manifest** for an agent skill: a small, signed
sidecar (`skill.proof.json`) that binds to a specific skill by content hash and
attests four things a consumer needs *before* it trusts the skill —

- **provenance** — who authored or derived it, from what (a source commit, or,
  for a *learned* skill, the attested episodes it was distilled from);
- **capabilities** — the least-privilege scope it is allowed to exercise
  (`action` + `resource`, the same vocabulary a capability grant uses);
- **verification** — which gates it passed, the reproducible evidence, and the
  resulting trust tier;
- **integrity** — a content hash and a detached signature, so any edit voids the
  proof and any holder can verify it offline.

`skillproof gate` then makes **verify-then-install a one-liner**: refuse a skill
whose proof is missing, tampered, under-tier, or over-scoped, before it ever
loads.

Two properties make it a standard, not a product:

- **A format and a verifier, not a runtime.** skillproof does not replace your
  harness's approval gate or sandbox. It *produces the portable attestation your
  gate consumes.* It needs only what every `SKILL.md` harness already has — a
  content hash and an interposable tool-dispatch log — which is exactly why it
  can stay harness-neutral and dependency-free.
- **Honest about its boundary.** Two of the four verification gates (intent
  classification, behavioral sandboxing) need an LLM or a sandbox that a
  zero-dep tool has no business pretending to be. skillproof runs the checks it
  *can* prove locally — static scanning and capability conformance — and
  **standardizes the evidence envelope** for the rest, so a verdict from any
  classifier or sandbox lands in one portable place.

## Why it belongs to this family
skillproof is the manifest that references the rest of the family — the piece
that makes the others click together:

- **[[capgrant-project]]** supplies the `capabilities` vocabulary *and* the
  conformance check: did the skill stay inside its declared scope?
- **[[provenant]]** supplies the provenance chain — and, for a skill *learned*
  from experience, the attested runs it was distilled from.
- **truecall** supplies runtime verification verdicts that become gate evidence.
- **skillbridge** *moves* a skill across harnesses; skillproof says *which* are
  safe to move and re-attaches the trust envelope so it survives the move.
- **constraintguard** keeps the skill's declared constraints alive at runtime.

## What it is not
- Not a sandbox, not a syscall interceptor, not a replacement for OS permissions.
- Not a key-distribution / PKI system. skillproof records *who* signed (HMAC for
  closed loops, ed25519 for open ones) and verifies it; it does not manage trust
  roots.
- Not an LLM classifier. It standardizes where an external intent/sandbox verdict
  is recorded; it does not run one.
- Not a catalog. It is the record a catalog (or a harness, or a CI job) emits and
  reads.

## The wedge
Everyone is shipping skill *stores*, *runtimes*, and *vendor catalogs*. The one
thing the research says is missing — and the one thing that makes trust
portable — is a neutral, zero-dependency, MIT **format**. That is the whole
family's bet, aimed at the fastest-moving surface in agent infrastructure:
skills as the substrate of continual learning.
