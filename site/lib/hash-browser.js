// skillproof playground — content hashing via the browser's WebCrypto, over the
// REAL canonicalize pre-image (identical to the Node core).
export function canonicalize(record) {
  const { id: _id, signature: _sig, ...rest } = record;
  return stableStringify(JSON.parse(JSON.stringify(rest)));
}
function stableStringify(value) {
  if (Array.isArray(value)) return "[" + value.map(stableStringify).join(",") + "]";
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + stableStringify(value[k])).join(",") + "}";
  }
  return JSON.stringify(value);
}
async function sha256Hex(bytes) {
  const buf = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
  const d = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
export async function computeId(record) {
  return "sha256:" + (await sha256Hex(canonicalize(record)));
}
// files: [{ rel, text }] — the same "<rel>\0<bytes>\0" canonical order as the CLI.
export async function skillContentHashFromFiles(files) {
  const enc = new TextEncoder();
  const parts = [];
  for (const f of [...files].sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))) {
    parts.push(enc.encode(f.rel), enc.encode("\0"), enc.encode(f.text), enc.encode("\0"));
  }
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return "sha256:" + (await sha256Hex(buf));
}
