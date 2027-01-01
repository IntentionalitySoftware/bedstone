import { T0, b64 } from "../kit.mjs";
import { base } from "./worlds.mjs";

const WIDE = "\u{1F600}";
const FULLWIDTH = "\uFF5E";

export async function encodingVectors(suite) {
  const { kit } = suite;
  const log = await base(kit);
  await log.record({ payload: { a: 1 } });
  const lines = await kit.bundleLines(log, { logId: kit.logIdOf("encoding") });
  const last = log.entries.length;
  const withLine = (index, edit) => lines.map((line, i) => (i === index ? edit(line) : line));
  const payloadAs = (text) => withLine(last, (line) => line.replace('"payload":{"a":1}', `"payload":${text}`));
  const negative = (id, description, content, expect) => suite.add(id, "verify", description, { fixture: suite.fixture(id, content), expect });

  await negative("neg-non-canonical-jcs", "An artifact record with its members in another order", withLine(1, (line) => {
    const { type, seq, digest, manifest } = JSON.parse(line);
    return JSON.stringify({ type, seq, digest, manifest });
  }), "DigestMismatch");
  await negative("neg-blank-line", "An empty line between two records", [...lines.slice(0, 2), "", ...lines.slice(2)], "DigestMismatch");
  const bytes = new TextEncoder().encode(`${lines.join("\n")}\n`);
  const broken = bytes.slice();
  broken[broken.indexOf("E".charCodeAt(0))] = 0xff;
  await negative("neg-invalid-utf8", "A record with a byte that is not UTF-8", broken, "InvalidManifest");
  await negative("neg-duplicate-member", "A manifest that repeats its kind", withLine(last, (line) => line.replace('"kind":"record"', '"kind":"record","kind":"record"')), "InvalidManifest");
  await negative("neg-duplicate-member-nested", "A payload that repeats a member", payloadAs('{"a":1,"a":1}'), "InvalidManifest");
  await negative("neg-duplicate-member-escaped", "A payload whose two names are equal after decoding escapes", payloadAs('{"a":1,"\\u0061":2}'), "InvalidManifest");
  await negative("neg-lone-surrogate-escape", "A payload with an unpaired surrogate escape", payloadAs('{"a":"\\ud800"}'), "InvalidManifest");
  await negative("neg-number-overflow-1e999", "A payload with a number beyond the range of a double", payloadAs('{"a":1e999}'), "InvalidManifest");

  const refused = async (id, description, kind, body, options, expect = "InvalidManifest") => {
    const copy = log.clone();
    await copy.push(kind, body, options);
    return suite.verify(id, description, copy, expect);
  };
  await refused("neg-unknown-member", "A record with a member that v0.3 does not define", "record", log.recordBody({ note: "x" }));
  await refused("neg-null-member", "A record whose schema is null", "record", log.recordBody({ schema: null }));
  await refused("neg-snake-case-member", "A record with policy_ref in place of policyRef", "record", log.recordBody(), {
    edit: ({ policyRef, ...rest }) => ({ ...rest, policy_ref: policyRef }),
  });
  const founder = { algorithm: "ed25519", id: "founder", public_key: log.keys.founder.material.publicKey, roles: ["promoter"] };
  const unsigned = {
    format: 1, kind: "inception", rp_id: "bedstone.example", allowed_origins: ["https://bedstone.example"],
    policy: { promotionQuorum: { k: 1 }, signers: { founder } }, initial_tree: {}, tree_digest: await kit.digestOf({}), signed_at: T0,
  };
  const oldDigest = await kit.digestOf(unsigned);
  const signature = await log.keys.founder.signBytes(new TextEncoder().encode(oldDigest));
  const old = { ...unsigned, signatures: [{ algorithm: "ed25519", signer_id: "founder", signature }] };
  await negative("neg-version-0-2", "A v0.2 inception manifest in a v0.3 bundle", await kit.bundleLines(
    { entries: [{ seq: 1, digest: oldDigest, artifact: old }], blobs: new Map(), repoId: `bedstone:${oldDigest}` },
    { logId: kit.logIdOf("encoding"), fingerprint: `sha256:${"0".repeat(64)}` },
  ), "InvalidManifest");

  await refused("neg-payload-over-64kib", "A payload of 65,537 canonical bytes", "record", log.recordBody({ payload: { a: "x".repeat(65_537 - '{"a":""}'.length) } }));
  const nested = (depth) => `${'{"a":'.repeat(depth - 1)}{}${"}".repeat(depth - 1)}`;
  await refused("neg-payload-depth-33", "A payload with a value at depth 33", "record", log.recordBody({ payload: JSON.parse(nested(34)) }));
  const deep = log.clone();
  await deep.record({ payload: { limit: "x".repeat(65_536 - '{"limit":"","nested":}'.length - nested(33).length + 1 - 1), nested: JSON.parse(nested(32)) } });
  await suite.verify("payload-at-both-limits", "A payload of at most 65,536 bytes whose deepest value is at depth 32", deep, { toSeq: 3 });
  // The record is at depth 0, its manifest at 1, the payload at 2, and the innermost object at 2 + n.
  const probe = (depth) => payloadAs(` ${nested(depth - 1)}`);
  await negative("nesting-depth-128-ok", "A line whose deepest value is at depth 128 parses. It is then refused only because it is not in canonical form", probe(128), "DigestMismatch");
  await negative("neg-nesting-depth-129", "The same line with a value at depth 129 does not parse", probe(129), "InvalidManifest");

  const large = log.clone();
  const entry = { ...large.blob("x"), mode: "100644" };
  const tree = Object.fromEntries(Array.from({ length: 39_500 }, (_, i) => [`f${i}`, entry]));
  await large.push("commit", { ref: "main", refMode: "tree", parents: [large.heads.main], tree, treeDigest: await kit.digestOf(tree), message: "" });
  await suite.verify("neg-manifest-over-4mib", "A commit whose canonical manifest is larger than 4,194,304 bytes", large, "InvalidManifest", { blobs: "none" });
  const [header, ...others] = await kit.bundleLines(log, { logId: kit.logIdOf("oversized") });
  await suite.add("neg-manifest-over-4mib-not-canonical", "verify", "A record that is not in canonical form is refused for its size before it is parsed", { fixture: suite.fixture("neg-manifest-over-4mib-not-canonical", [header, `${" ".repeat(4_195_328)}${others[0]}`, ...others.slice(1)]), expect: "InvalidManifest" });
  await suite.add("neg-bundle-record-too-long", "verify", "A record that is too long is refused before its line feed, which never comes", { fixture: suite.fixture("neg-bundle-record-too-long", `${header}\n${"x".repeat(4_195_329)}`), expect: "InvalidManifest" });

  const values = log.clone();
  await values.record({ payload: { tie: 1424953923781206.25, small: 1e-7, large: 1e21, zero: 0 } });
  await suite.verify("jcs-number-tie-rounds-to-even", "1424953923781206.25 is written as 1424953923781206.2", values, { toSeq: 3 });
  const proto = log.clone();
  await proto.push("record", log.recordBody({ payload: JSON.parse('{"__proto__":{"a":1},"constructor":2}') }));
  await suite.verify("payload-member-named-proto", "A payload member named __proto__ is ordinary data", proto, { toSeq: 3 });
  const order = log.clone();
  await order.commit({ files: { [WIDE]: "wide", [FULLWIDTH]: "fullwidth" } });
  await order.record({ payload: { [WIDE]: 1, [FULLWIDTH]: 2 } });
  await suite.verify("sort-order-utf16-vs-utf8", "Names with U+1F600 and U+FF5E sort by UTF-16 code unit, so U+1F600 comes first", order, { toSeq: 4 });

  await negative("neg-tampered-digest", "An artifact record whose digest has one digit changed", withLine(last, (line) => line.replace(/"digest":"(.)/, (_, digit) => `"digest":"${digit === "0" ? "1" : "0"}`)), "DigestMismatch");
  await negative("neg-tampered-blob", "A blob record whose bytes have the right length and the wrong content", lines.map((line) =>
    line.includes('"type":"blob"') ? kit.jcs({ ...JSON.parse(line), bytes: b64("X".repeat(JSON.parse(line).size)) }) : line), "DigestMismatch");
  await refused("neg-tree-digest-mismatch", "A commit whose treeDigest is not the digest of its tree", "commit", { ...(await log.commitBody()), treeDigest: "0".repeat(64) }, {}, "DigestMismatch");
  const stream = await base(kit, { refModes: { events: "log" } });
  await stream.push("commit", { ...(await stream.commitBody({ ref: "events" })), entriesDigest: "0".repeat(64) });
  await suite.verify("neg-entries-digest-mismatch", "A log commit whose entriesDigest is not the digest of its entries", stream, "DigestMismatch");
  await refused("neg-tree-path-prefix-of-another", "A tree that holds both a and a/b", "commit", await log.commitBody({ files: { a: "1", "a/b": "2" } }));
  await refused("neg-path-prefix-trailing-slash", "A path rule whose prefix ends in a slash", "policy", await log.policyBody({ pathRules: [{ prefix: "docs/", allowedRoles: ["steward"] }] }));
}
