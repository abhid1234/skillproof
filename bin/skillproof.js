#!/usr/bin/env node
// skillproof CLI — attest / verify / gate / tier.
//
// Exit codes: 0 = ok, 1 = usage/runtime error, 2 = gate refused (so it can guard
// a skill-load hook or CI, the same way `cg budget`/`cg conformance` do).

import { readFileSync, existsSync } from "node:fs";
import { attest, verify, gate, writeProof, loadProof } from "../src/index.js";
import { deriveTier } from "../src/tier.js";
import { generateKeypair } from "../src/sign.js";

function die(msg) {
  process.stderr.write(`skillproof: ${msg}\n`);
  process.exit(1);
}

// Parse repeatable `--cap action:resource` and flags into { caps, flags }.
function parseArgs(argv) {
  const caps = [];
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--cap") {
      const v = argv[++i] || "";
      const c = v.indexOf(":");
      if (c === -1) die(`--cap must be action:resource, got "${v}"`);
      caps.push({ action: v.slice(0, c), resource: v.slice(c + 1) });
    } else if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) flags[a.slice(2, eq)] = a.slice(eq + 1);
      else if (argv[i + 1] && !argv[i + 1].startsWith("--")) flags[a.slice(2)] = argv[++i];
      else flags[a.slice(2)] = true;
    } else {
      positional.push(a);
    }
  }
  return { caps, flags, positional };
}

// Resolve a signing/verifying key: --key <inline> or --key-file <path>.
function resolveKey(flags) {
  if (flags["key-file"]) return readFileSync(flags["key-file"], "utf8");
  if (typeof flags.key === "string") return flags.key;
  return undefined;
}

const [cmd, ...rest] = process.argv.slice(2);
const { caps, flags, positional } = parseArgs(rest);
const dir = positional[0];

function requireDir() {
  if (!dir || !existsSync(dir)) die(`skill directory not found: ${dir || "(none)"}`);
}

switch (cmd) {
  case "attest": {
    requireDir();
    const sign = flags.sign ? { scheme: flags.sign, key: resolveKey(flags) } : undefined;
    if (sign && !sign.key) die("--sign requires --key or --key-file");
    const proof = attest(dir, {
      capabilities: caps,
      signer: flags.signer,
      source: flags.source,
      derived_from: flags["derived-from"] ? String(flags["derived-from"]).split(",") : undefined,
      sign,
      at: flags.at,
    });
    const out = writeProof(dir, proof);
    process.stdout.write(`attested ${proof.skill.name} → ${proof.verification.tier} (${out})\n`);
    if (flags.json) process.stdout.write(JSON.stringify(proof, null, 2) + "\n");
    break;
  }
  case "verify": {
    requireDir();
    const v = verify(dir, { key: resolveKey(flags) });
    if (flags.json) {
      process.stdout.write(JSON.stringify(v, null, 2) + "\n");
    } else {
      process.stdout.write(`${v.valid ? "VALID" : "INVALID"} — tier ${v.tier} (${v.meaning || ""})\n`);
      for (const c of v.checks) process.stdout.write(`  [${c.pass ? "ok" : "XX"}] ${c.id}: ${c.detail}\n`);
      for (const e of v.errors) process.stdout.write(`  !! ${e.path || "(root)"}: ${e.message}\n`);
    }
    process.exit(v.valid ? 0 : 2);
    break;
  }
  case "gate": {
    requireDir();
    const g = gate(dir, { minTier: flags["min-tier"] || "T2", key: resolveKey(flags) });
    if (flags.json) {
      process.stdout.write(JSON.stringify({ allow: g.allow, tier: g.tier, minTier: g.minTier, reasons: g.reasons }, null, 2) + "\n");
    } else {
      process.stdout.write(`${g.allow ? "ALLOW" : "REFUSE"} — tier ${g.tier} vs required ${g.minTier}\n`);
      for (const r of g.reasons) process.stdout.write(`  - ${r}\n`);
    }
    process.exit(g.allow ? 0 : 2);
    break;
  }
  case "tier": {
    requireDir();
    let proof;
    try {
      proof = loadProof(dir);
    } catch (e) {
      die(e.message);
    }
    const t = deriveTier(proof);
    process.stdout.write(`${t.tier} — ${t.meaning}\n`);
    for (const r of t.reasons) process.stdout.write(`  - ${r}\n`);
    break;
  }
  case "keygen": {
    const { publicKey, privateKey } = generateKeypair();
    process.stdout.write(privateKey + publicKey);
    break;
  }
  default:
    process.stdout.write(
      "skillproof — the open trust manifest for AI-agent skills\n\n" +
        "usage:\n" +
        "  skillproof attest <skill-dir> [--cap action:resource ...] [--signer id] [--source s]\n" +
        "                                [--sign hmac|ed25519 --key K | --key-file F] [--json]\n" +
        "  skillproof verify <skill-dir> [--key K | --key-file F] [--json]\n" +
        "  skillproof gate   <skill-dir> --min-tier T3 [--key K | --key-file F] [--json]   # exit 2 if refused\n" +
        "  skillproof tier   <skill-dir>\n" +
        "  skillproof keygen                                                                # ed25519 keypair (PEM)\n"
    );
    process.exit(cmd ? 1 : 0);
}
