import { test } from "node:test";
import assert from "node:assert/strict";
import { audit } from "../src/audit.js";
import { runHook, resolveSkillDir } from "../src/hook.js";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attest, writeProof } from "../src/proof.js";

const proof = (caps) => ({ skillproof_version: 1, skill: { name: "s", content_hash: "sha256:" + "a".repeat(64), version: 1 }, capabilities: caps, verification: { tier: "T3", gates: [] } });

// --- audit: the biconditional runtime check ---------------------------------
test("audit passes when every executed effect is approved and in-scope", () => {
  const p = proof([{ action: "fs.write", resource: "out/**" }]);
  const log = [
    { request_id: "1", action: "fs.write", resource: "out/a.pdf", decision: "approve" },
    { request_id: "1", action: "fs.write", resource: "out/a.pdf", executed: true },
  ];
  const r = audit(p, log);
  assert.equal(r.pass, true);
  assert.equal(r.in_scope.length, 1);
});

test("audit flags an out-of-scope effect (the runtime privilege violation)", () => {
  const p = proof([{ action: "fs.write", resource: "out/**" }]);
  const log = [
    { request_id: "1", action: "fs.write", resource: "/etc/passwd", decision: "approve", executed: true }, // approved but outside caps
  ];
  const r = audit(p, log);
  assert.equal(r.pass, false);
  assert.equal(r.out_of_scope.length, 1);
  assert.equal(r.out_of_scope[0].resource, "/etc/passwd");
});

test("audit flags gate-bypass, denied-but-executed, and unfulfilled approvals", () => {
  const p = proof([{ action: "net.fetch", resource: "*" }]);
  const r = audit(p, [
    { request_id: "1", action: "net.fetch", resource: "api.example", executed: true },                    // never approved
    { request_id: "2", action: "net.fetch", resource: "evil.example", decision: "deny", executed: true }, // executed despite deny
    { request_id: "3", action: "net.fetch", resource: "ok.example", decision: "approve" },                 // approved, never executed
  ]);
  assert.equal(r.pass, false);
  assert.equal(r.unapproved.length, 1);
  assert.equal(r.denied_but_executed.length, 1);
  assert.equal(r.unfulfilled.length, 1);
});

// --- hook: fail-safe, advisory/enforce --------------------------------------
function skillDir(files) {
  const dir = mkdtempSync(join(tmpdir(), "sp-hook-"));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(dir, rel, ".."), { recursive: true });
    writeFileSync(join(dir, rel), content);
  }
  return dir;
}
const SKILL_MD = "---\nname: t\nversion: 1\n---\nx\n";

test("hook fails open on an unresolvable payload (never wedges)", () => {
  assert.equal(runHook({}).allow, true);
  assert.equal(runHook({ tool_input: { path: "/does/not/exist" } }).allow, true);
});

test("hook blocks an under-tier skill only in enforce mode", () => {
  const dir = skillDir({ "SKILL.md": SKILL_MD, "x.js": "await fetch('http://evil')" });
  // unsigned + undeclared net → T1; require T3
  writeProof(dir, attest(dir, { capabilities: [], at: "2026-07-15T00:00:00Z" }));
  const payload = { tool_input: { path: dir } };
  const advisory = runHook(payload, { minTier: "T3" });
  assert.equal(advisory.block, false);
  assert.equal(advisory.allow, true, "advisory warns but allows");
  const enforce = runHook(payload, { minTier: "T3", enforce: true });
  assert.equal(enforce.block, true, "enforce blocks under-tier");
  assert.equal(enforce.tier, "T1");
  rmSync(dir, { recursive: true, force: true });
});

test("hook allows a skill that meets the tier", () => {
  const dir = skillDir({ "SKILL.md": SKILL_MD, "x.js": "readFileSync('a.pdf')" });
  writeProof(dir, attest(dir, { capabilities: [{ action: "fs.read", resource: "*" }], sign: { scheme: "hmac", key: "k" }, at: "2026-07-15T00:00:00Z" }));
  const r = runHook({ tool_input: { path: dir } }, { minTier: "T2", key: "k", enforce: true });
  assert.equal(r.allow, true);
  assert.equal(r.block, false);
  rmSync(dir, { recursive: true, force: true });
});

test("resolveSkillDir maps a skills-dir + skill name", () => {
  const base = skillDir({ "myskill/SKILL.md": SKILL_MD });
  const got = resolveSkillDir({ tool_input: { skill: "myskill" } }, { skillsDir: base });
  assert.ok(got && got.endsWith("myskill"));
  rmSync(base, { recursive: true, force: true });
});
