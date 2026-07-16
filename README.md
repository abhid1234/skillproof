# skillproof

**The open trust manifest for AI-agent skills.** Zero dependencies.

A skill you download is code + instructions that will run inside your agent — and
about **1 in 4 community skills carries a vulnerability**. The ecosystem's answer
is "verify, then install, then constrain." But trust dies at every boundary: a
skill verified in one catalog arrives in your harness as an unlabeled blob.

skillproof is a small, signed sidecar (`skill.proof.json`) that travels with a
skill and attests four things a consumer needs *before* trusting it:

- **provenance** — who authored or derived it, from what (incl. the attested
  episodes a *learned* skill was distilled from);
- **capabilities** — the least-privilege scope it may exercise (`action` +
  `resource`);
- **verification** — which gates it passed, the reproducible evidence, and the
  resulting **trust tier** (T1–T4);
- **integrity** — a content hash + detached signature, checkable offline; any
  edit voids the proof.

```bash
skillproof attest ./my-skill --sign ed25519 --key key.pem   # bind provenance + caps + sign
skillproof verify ./my-skill                                # run static + conformance gates, derive tier
skillproof gate   ./my-skill --min-tier T3                  # verify-then-install, in one line (exit 2 to block)
```

**A format and a verifier, not a runtime.** skillproof doesn't replace your
harness's approval gate or sandbox — it produces the portable attestation your
gate consumes. It runs the checks it can prove with zero dependencies (static
scan + capability conformance) and standardizes the evidence envelope for the
gates that need an LLM or a sandbox.

See [`SPEC.md`](SPEC.md) for the format and [`vision.md`](vision.md) for the why.

> Part of an open, dependency-free family of agent-infrastructure formats
> (capgrant, provenant, truecall, skillbridge, constraintguard, …).

_Status: v0.1 core landed — `attest` / `verify` / `gate` / `tier` with G1 (static
scan) + G4 (capability conformance), HMAC + ed25519 signing, and 16 passing tests.
Next: the runtime `audit` (biconditional side-effect check) and a Claude Code
skill-load hook. Run the tests: `npm test`._

## License
MIT © Abhi Das
