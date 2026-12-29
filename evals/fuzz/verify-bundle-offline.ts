import {
  canonicalizeJcs,
  decodeBundle,
  sha256Hex,
  utf8Encode,
  verifyRepository,
} from "../../packages/core/dist/index.js";

async function readStdinBytes(): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? utf8Encode(chunk) : new Uint8Array(chunk));
  }
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

const bytes = await readStdinBytes();
const decoded = await decodeBundle(bytes);
if (!decoded.ok) {
  process.stdout.write(JSON.stringify({ ok: false, stage: "decode", error: decoded.error }));
  process.exit(0);
}

const verified = await verifyRepository(
  {
    expectedBedstoneId: decoded.value.bedstoneId,
    artifacts: decoded.value.records.map((r) => ({
      rawJson: r.rawJson,
      expectedDigest: r.digest,
    })),
  },
  {
    ports: { blobs: decoded.value.blobStore },
    mode: "offline",
    verifyBlobs: true,
  },
);
if (!verified.ok) {
  process.stdout.write(JSON.stringify({ ok: false, stage: "verify", error: verified.error }));
  process.exit(0);
}

const canon = canonicalizeJcs(verified.value);
if (!canon.ok) {
  process.stdout.write(JSON.stringify({ ok: false, stage: "canonicalize", error: canon.error }));
  process.exit(0);
}
const stateSha = await sha256Hex(canon.value);
process.stdout.write(
  JSON.stringify({
    ok: true,
    bedstoneId: verified.value.bedstoneId,
    artifactCount: verified.value.artifacts.length,
    blobCount: decoded.value.blobs.size,
    stateSha,
  }),
);
