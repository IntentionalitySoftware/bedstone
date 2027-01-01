/**
 * Builds signed logs, bundles, and checkpoints for the conformance generator and the unit tests.
 * It signs whatever it is told to and verifies nothing, so it can also build invalid logs.
 * Every key comes from a fixed seed: these are public test keys, and nothing real may use them.
 */
import { createECDH, createHash } from "node:crypto";

/** 2027-01-01T00:00:00Z. Every log starts here. */
export const T0 = 1_798_761_600_000;
export const RP_ID = "bedstone.example";
export const ORIGIN = "https://bedstone.example";

export const UP = 0x01;
export const UV = 0x04;
export const BE = 0x08;
export const BS = 0x10;

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const CURVES = {
  "ecdsa-p256": { name: "P-256", ecdh: "prime256v1", hash: "sha256", size: 32, n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n },
  "ecdsa-p384": {
    name: "P-384",
    ecdh: "secp384r1",
    hash: "sha384",
    size: 48,
    n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  },
};
const ALL_ROLES = ["promoter", "steward", "contributor", "stage", "observer", "approver"];

export const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
export const unb64 = (text) => new Uint8Array(Buffer.from(text, "base64url"));
export const sha256Hex = (data) => createHash("sha256").update(data).digest("hex");

/** The other valid form of an ECDSA signature: `(r, n - s)`. */
export function malleate(type, signature) {
  const { n, size } = CURVES[type];
  const s = BigInt(`0x${Buffer.from(signature.subarray(size)).toString("hex")}`);
  const out = new Uint8Array(signature);
  out.set(Buffer.from((n - s).toString(16).padStart(2 * size, "0"), "hex"), size);
  return out;
}

export function isHighS(type, signature) {
  const { n, size } = CURVES[type];
  return BigInt(`0x${Buffer.from(signature.subarray(size)).toString("hex")}`) > n / 2n;
}

async function primitiveKey(type, name) {
  const label = `bedstone v0.3 test key: ${name}: ${type}`;
  const { subtle } = globalThis.crypto;
  if (type === "ml-dsa-65") {
    const seed = createHash("sha256").update(label).digest();
    const privateKey = await subtle.importKey("raw-seed", seed, { name: "ML-DSA-65" }, true, ["sign"]);
    return { privateKey, publicKey: (await subtle.exportKey("jwk", privateKey)).pub };
  }
  if (type === "ed25519") {
    const seed = createHash("sha256").update(label).digest();
    const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
    const privateKey = await subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    return { privateKey, publicKey: (await subtle.exportKey("jwk", privateKey)).x };
  }
  const curve = CURVES[type];
  const secret = createHash(curve.hash).update(label).digest();
  const ecdh = createECDH(curve.ecdh);
  ecdh.setPrivateKey(secret);
  const point = ecdh.getPublicKey();
  const jwk = {
    kty: "EC",
    crv: curve.name,
    d: b64(secret),
    x: b64(point.subarray(1, 1 + curve.size)),
    y: b64(point.subarray(1 + curve.size)),
  };
  const privateKey = await subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: curve.name }, false, ["sign"]);
  return { privateKey, publicKey: b64(point) };
}

function applyDelta(base, { set = {}, remove = [] }) {
  const kept = Object.entries(base).filter(([path]) => !remove.includes(path));
  return { ...Object.fromEntries(kept), ...set };
}

export function createKit(core) {
  const must = (result) => {
    if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message} ${result.error.path ?? ""}`);
    return result.value;
  };
  const jcs = (value) => must(core.canonicalizeJcs(value));
  const digestOf = async (value) => must(await core.digestJson(value));

  const cache = new Map();

  /** A key handle: its public material, and how it signs. `profile` is one of the nine of §3.2. */
  function key(name, profile = "ed25519") {
    const id = `${name}/${profile}`;
    if (!cache.has(id)) cache.set(id, createKey(name, profile));
    return cache.get(id);
  }

  async function createKey(name, profile) {
    const [type, companionType] = profile.split("+");
    const primitive = type === "webauthn-es256" ? "ecdsa-p256" : type;
    const primary = await primitiveKey(primitive, name);
    const companion = companionType && (await primitiveKey(companionType, `${name} companion`));
    const sign = (which, bytes) => core.signMessage(which, which === "ml-dsa-65" && companion ? companion.privateKey : primary.privateKey, bytes).then(must);
    return {
      name,
      profile,
      type,
      material: {
        type,
        publicKey: primary.publicKey,
        ...(companion ? { companion: { type: companionType, publicKey: companion.publicKey } } : {}),
      },
      /** Signs raw bytes with the primary key. */
      signBytes: (bytes) => core.signMessage(primitive, primary.privateKey, bytes).then(must),
      /** Signs with the right curve and the wrong hash. */
      signWithHash: async (bytes, hash) =>
        new Uint8Array(await globalThis.crypto.subtle.sign({ name: "ECDSA", hash }, primary.privateKey, bytes)),
      async signEntry(digest, options = {}) {
        const message = options.message ?? core.signingInput(digest);
        const entry =
          type === "webauthn-es256"
            ? await assertion(digest, options, (bytes) => core.signMessage(primitive, primary.privateKey, bytes).then(must))
            : { type, sig: must(await core.signMessage(primitive, primary.privateKey, message)) };
        return companion ? { ...entry, companion: { type: companionType, sig: await sign("ml-dsa-65", message) } } : entry;
      },
    };
  }

  /** What an authenticator returns for a digest. Each option replaces one part of an honest assertion. */
  async function assertion(digest, options, signBytes) {
    const { rpId = RP_ID, origin = ORIGIN, type = "webauthn.get", flags = UP | UV, extraData = new Uint8Array(0) } = options;
    const authenticatorData = options.authenticatorData ?? new Uint8Array([
      ...createHash("sha256").update(rpId).digest(),
      flags,
      0, 0, 0, 7,
      ...extraData,
    ]);
    const challenge = options.challenge ?? b64(Buffer.from(digest, "hex"));
    const clientData = { type, challenge, origin, ...options.clientMembers };
    const clientDataJson = Buffer.from(options.clientDataText?.(clientData) ?? JSON.stringify(clientData));
    const signed = Buffer.concat([authenticatorData, createHash("sha256").update(clientDataJson).digest()]);
    const raw = unb64(await signBytes(signed));
    const der = must(core.ecdsaP1363ToDer(raw));
    return {
      type: "webauthn-es256",
      sig: b64(options.signature?.(der, raw) ?? der),
      authenticatorData: b64(authenticatorData),
      clientDataJson: b64(clientDataJson),
      ...(options.credentialId !== undefined ? { credentialId: options.credentialId } : {}),
    };
  }

  /** A repository log under construction. */
  class Log {
    keys = {};
    entries = [];
    blobs = new Map();
    heads = {};
    lengths = {};
    now = T0;
    policy = undefined;
    policyDigest = undefined;
    repoId = undefined;

    clone() {
      const copy = Object.assign(new Log(), this);
      copy.keys = { ...this.keys };
      copy.entries = [...this.entries];
      copy.blobs = new Map(this.blobs);
      copy.heads = { ...this.heads };
      copy.lengths = { ...this.lengths };
      return copy;
    }

    /** The log without some artifacts. Every other artifact keeps its `seq`. */
    without(...digests) {
      const copy = this.clone();
      copy.entries = copy.entries.filter(({ digest }) => !digests.includes(digest));
      return copy;
    }

    /** The log up to and including `seq`. */
    upTo(seq) {
      const copy = this.clone();
      copy.entries = copy.entries.filter((entry) => entry.seq <= seq);
      return copy;
    }

    /** Key entries for a policy. Each value is a list of roles, or `{ key?, profile?, roles, … }`. */
    async keyEntries(specs) {
      const entries = {};
      for (const [id, spec] of Object.entries(specs)) {
        const { key: handle, profile, roles, ...rest } = Array.isArray(spec) ? { roles: spec } : spec;
        this.keys[id] = (await handle) ?? (await key(id, profile));
        entries[id] = { id, ...this.keys[id].material, roles: roles ?? ALL_ROLES, ...rest };
      }
      return entries;
    }

    /** Stores text or bytes as a blob and returns what names it. */
    blob(content) {
      const bytes = new Uint8Array(Buffer.from(content));
      const sha256 = sha256Hex(bytes);
      this.blobs.set(sha256, bytes);
      return { sha256, size: bytes.length };
    }

    /** A file tree from `{ path: content }` or `{ path: { content, mode } }`. */
    tree(files) {
      const tree = {};
      for (const [path, file] of Object.entries(files)) {
        const { content, mode = "100644" } = typeof file === "string" || file instanceof Uint8Array ? { content: file } : file;
        tree[path] = { ...this.blob(content), mode };
      }
      return tree;
    }

    /** Signs an artifact without adding it to the log. */
    async make(kind, body, { by = "founder", at, sign, edit } = {}) {
      const signers = (Array.isArray(by) ? by : [by]).map((signer) => (typeof signer === "string" ? { keyId: signer } : signer));
      let unsigned = {
        version: "0.3",
        kind,
        ...(kind === "inception" ? {} : { repoId: this.repoId, policyRef: this.policyDigest }),
        signedAt: at ?? this.now + 1000,
        signers: signers.map(({ keyId, delegation }) => ({ keyId, ...(delegation ? { delegation } : {}) })),
        ...body,
      };
      unsigned = edit?.(unsigned) ?? unsigned;
      const digest = must(await core.digestSigned(unsigned));
      let signatures = [];
      for (const { keyId, key: handle, assertion: options } of signers) {
        const signer = (await handle) ?? this.keys[keyId] ?? (await key(keyId));
        signatures.push(await signer.signEntry(digest, options));
      }
      signatures = (await sign?.(signatures, digest, unsigned)) ?? signatures;
      return { digest, artifact: { ...unsigned, signatures } };
    }

    /** Appends an artifact as it is. */
    add({ digest, artifact }, seq = (this.entries.at(-1)?.seq ?? 0) + 1) {
      this.entries.push({ seq, digest, artifact });
      this.now = Math.max(this.now, artifact.signedAt);
      const { kind } = artifact;
      if (kind === "inception") {
        this.repoId = `bedstone:${digest}`;
        this.heads.main = digest;
      }
      if (kind === "inception" || kind === "policy") {
        this.policy = artifact.policy;
        this.policyDigest = digest;
      }
      if (kind === "commit" || kind === "promote") {
        this.heads[artifact.ref] = digest;
        if (artifact.refMode === "log") this.lengths[artifact.ref] = artifact.logLength;
      }
      return digest;
    }

    async push(kind, body, options) {
      return this.add(await this.make(kind, body, options));
    }

    get(digest) {
      return this.entries.find((entry) => entry.digest === digest).artifact;
    }

    /** The complete tree of an artifact in the log. */
    treeAt(digest) {
      const artifact = this.get(digest);
      if (artifact.kind === "promote") return this.treeAt(artifact.sourceStages[0]);
      return artifact.tree ?? applyDelta(this.treeAt(artifact.parents?.[0] ?? artifact.baseCommit), artifact.treeDelta);
    }

    /** The tree members of a commit or stage: complete `files`, or a `delta` of `{ set: files, remove }` against `base`. */
    async treeMembers(files, delta, base) {
      if (!delta) {
        const tree = this.tree(files);
        return { tree, treeDigest: await digestOf(tree) };
      }
      const treeDelta = { ...(delta.set ? { set: this.tree(delta.set) } : {}), ...(delta.remove ? { remove: delta.remove } : {}) };
      return { treeDelta, treeDigest: await digestOf(applyDelta(this.treeAt(base), treeDelta)) };
    }

    mode(ref) {
      return this.entries.some(({ artifact }) => artifact.policy?.refModes?.[ref] === "log") ? "log" : "tree";
    }

    async inceptionBody({ keys, files = { "README.md": "# Example\n" }, rpId = RP_ID, allowedOrigins = [ORIGIN], metadata, forkedFrom, policyOrigins, ...policy }) {
      const tree = this.tree(files);
      return {
        rpId,
        allowedOrigins,
        policy: { keys: await this.keyEntries(keys), promotionQuorum: { k: 1 }, ...policy, ...(policyOrigins ? { allowedOrigins: policyOrigins } : {}) },
        tree,
        treeDigest: await digestOf(tree),
        ...(metadata ? { metadata } : {}),
        ...(forkedFrom ? { forkedFrom } : {}),
      };
    }

    async policyBody({ keys, reason, replace = false, ...changes }) {
      const policy = { ...(replace ? {} : this.policy), ...changes };
      if (keys) policy.keys = { ...(replace ? {} : this.policy.keys), ...(await this.keyEntries(keys)) };
      for (const name of Object.keys(policy)) if (policy[name] === undefined) delete policy[name];
      return { policy, ...(reason !== undefined ? { reason } : {}) };
    }

    setPolicy(changes, options) {
      return this.policyBody(changes).then((body) => this.push("policy", body, options));
    }

    async commitBody({ ref = "main", files, delta, entries, parents, message = "Update", ...rest } = {}) {
      const head = this.heads[ref];
      if (this.mode(ref) === "log") {
        const appended = entries ?? [this.blob(`entry on ${ref} at ${this.now}\n`)];
        return {
          ref,
          refMode: "log",
          parents: parents ?? (head ? [head] : []),
          entries: appended,
          entriesDigest: await digestOf(appended),
          logLength: (this.lengths[ref] ?? 0) + appended.length,
          message,
          ...rest,
        };
      }
      const from = parents ?? [head ?? this.heads.main];
      const members = await this.treeMembers(files ?? { "README.md": `# Example at ${this.now}\n` }, delta, from[0]);
      return { ref, refMode: "tree", parents: from, ...members, message, ...rest };
    }

    commit(body, options) {
      return this.commitBody(body).then((full) => this.push("commit", full, options));
    }

    async stageBody({ ref = "main", files, delta, entries, base, sources, summary = "Proposal", ...rest } = {}) {
      const common = { targetRef: ref, baseCommit: base ?? this.heads[ref] ?? this.heads.main, summary, ...rest };
      if (this.mode(ref) === "log") {
        const proposed = entries ?? [this.blob(`proposal on ${ref} at ${this.now}\n`)];
        return { ...common, refMode: "log", entries: proposed, entriesDigest: await digestOf(proposed) };
      }
      const members = await this.treeMembers(files ?? { "README.md": `# Proposal at ${this.now}\n` }, delta, common.baseCommit);
      return { ...common, refMode: "tree", ...members, ...(sources ? { sourceStages: sources } : {}) };
    }

    stage(body, options = { by: "builder" }) {
      return this.stageBody(body).then((full) => this.push("stage", full, options));
    }

    approvalBody(targetDigest, { decision = "approved", scope, comment } = {}) {
      return { targetDigest, decision, ...(scope ? { scope } : {}), ...(comment ? { comment } : {}) };
    }

    approve(target, { scope, decision, comment, ...options } = {}) {
      return this.push("approval", this.approvalBody(target, { scope, decision, comment }), { by: "reviewer", ...options });
    }

    reject(target, options) {
      return this.approve(target, { ...options, decision: "rejected" });
    }

    async promoteBody(stages, { approvals, ref, parents, ...rest } = {}) {
      const sources = (Array.isArray(stages) ? stages : [stages]).map((digest) => [digest, this.get(digest)]);
      const [, first] = sources[0];
      const target = ref ?? first.targetRef;
      const head = this.heads[target];
      const common = {
        ref: target,
        refMode: first.refMode,
        sourceStages: sources.map(([digest]) => digest),
        ...(approvals ? { approvalDigests: approvals } : {}),
      };
      if (first.refMode === "tree") return { ...common, parents: parents ?? [head ?? first.baseCommit], treeDigest: first.treeDigest, ...rest };
      const landed = sources.flatMap(([, stage]) => stage.entries ?? []);
      return {
        ...common,
        parents: parents ?? (head ? [head] : []),
        entriesDigest: await digestOf(landed),
        logLength: (this.lengths[target] ?? 0) + landed.length,
        ...rest,
      };
    }

    promote(stages, { by, at, sign, edit, ...body } = {}) {
      return this.promoteBody(stages, body).then((full) => this.push("promote", full, { by, at, sign, edit }));
    }

    recordBody({ topic = "note", targets = [], payload = {}, prev, ...rest } = {}) {
      return { topic, targetDigests: targets, payload, ...(prev ? { prevRecordDigest: prev } : {}), ...rest };
    }

    record(body, options) {
      return this.push("record", this.recordBody(body), options);
    }

    /** `delegate` is a key handle. */
    async delegationBody({ issuer = "founder", id = "agent", delegate, kinds = ["stage", "record"], ttl = 86_400_000, ...rest } = {}) {
      const handle = (await delegate) ?? (await key(id));
      return {
        issuerKeyId: issuer,
        delegateKeyId: id,
        delegateKey: handle.material,
        allowedKinds: kinds,
        notBefore: this.now,
        expiresAt: this.now + ttl,
        ...rest,
      };
    }

    async delegate(body = {}, options = {}) {
      return this.push("delegation", await this.delegationBody(body), { by: body.issuer ?? "founder", ...options });
    }

    revoke(body, options) {
      return this.push("revocation", body, options);
    }
  }

  async function start(spec, options) {
    const log = new Log();
    await log.push("inception", await log.inceptionBody(spec), { at: T0, ...options });
    return log;
  }

  const items = (log) => log.entries.map(({ seq, digest, artifact }) => ({ seq, digest, artifact }));

  /** The state of a log that must verify. */
  const stateOf = async (log) => must(await core.verifyRepository(items(log)));

  /** The state after the longest prefix of the log that verifies. */
  async function longestValidState(log) {
    let state;
    for (const { seq, artifact } of log.entries) {
      const verified = await core.verifyCandidate(state, artifact);
      if (!verified.ok) break;
      state = await core.appendArtifact(state, verified.value, seq);
    }
    return state;
  }

  const logIdOf = (name) => sha256Hex(`log id: ${name}`).slice(0, 32);

  /**
   * Writes a full bundle of any log, valid or not, line by line. `headStateFingerprint` describes the
   * longest valid prefix. `edit` may replace the records before they are serialized.
   */
  async function bundleLines(log, { logId, checkpoints = [], blobs = "all", toSeq, fingerprint, omitBlobs = [], edit } = {}) {
    const state = fingerprint ? undefined : await longestValidState(log);
    const headStateFingerprint = fingerprint ?? (state ? core.computeStateFingerprint(state).stateFingerprint : `sha256:${"0".repeat(64)}`);
    const last = toSeq ?? log.entries.at(-1)?.seq ?? 0;
    const named = new Set(log.entries.flatMap(({ artifact }) => core.namedBlobs(artifact).map(({ sha256 }) => sha256)));
    const carried = blobs === "none" ? [] : [...named].filter((sha256) => log.blobs.has(sha256) && !omitBlobs.includes(sha256)).sort();
    let records = [
      { type: "bundle", version: "0.3", repoId: log.repoId, logId, mode: "full", fromSeq: 0, toSeq: last, blobs, headStateFingerprint },
      ...log.entries.map(({ seq, digest, artifact }) => ({ type: "artifact", seq, digest, manifest: artifact })),
      ...carried.map((sha256) => ({ type: "blob", sha256, size: log.blobs.get(sha256).length, bytes: b64(log.blobs.get(sha256)) })),
      ...checkpoints.map(({ atSeq, digest, artifact }) => ({ type: "checkpoint", atSeq, digest, checkpoint: artifact })),
      { type: "end", artifactCount: log.entries.length, blobCount: carried.length, checkpointCount: checkpoints.length, toSeq: last },
    ];
    records = edit?.(records) ?? records;
    return records.map((record) => (typeof record === "string" ? record : jcs(record)));
  }

  const bundle = async (log, options) => `${(await bundleLines(log, options)).join("\n")}\n`;

  /** A delta bundle cut by core from a log that verifies. */
  async function delta(log, { logId, since, blobs = log.blobs, checkpoints = [], toSeq }) {
    const state = await stateOf(log);
    const base = must(core.stateFingerprintAt(state, since)).stateFingerprint;
    return must(
      await core.encodeBundle(state, {
        logId,
        sinceSeq: since,
        baseStateFingerprint: base,
        blobs,
        ...(toSeq !== undefined ? { toSeq } : {}),
        checkpoints: checkpoints.map(({ atSeq, artifact }) => ({ atSeq, checkpoint: artifact })),
      }),
    );
  }

  /** A signed checkpoint of a log that verifies, at `atSeq` or at its end. */
  async function checkpoint(log, { by = ["witness"], previous, atSeq = log.entries.at(-1).seq, at, edit, sign } = {}) {
    const state = await core.stateAt(await stateOf(log), atSeq);
    const signers = by.map((signer) => (typeof signer === "string" ? { keyId: signer } : signer));
    let unsigned = must(
      core.buildCheckpoint(state, {
        signedAt: at ?? state.log.at(-1).artifact.signedAt + 1000,
        signers: signers.map(({ keyId }) => ({ keyId })),
        ...(previous ? { previous: { checkpointVersion: previous.artifact.checkpointVersion, checkpointDigest: previous.digest } } : {}),
      }),
    );
    unsigned = edit?.(unsigned) ?? unsigned;
    const digest = must(await core.digestSigned(unsigned));
    let signatures = [];
    for (const { keyId, key: handle } of signers) {
      signatures.push(await ((await handle) ?? log.keys[keyId] ?? (await key(keyId))).signEntry(digest));
    }
    signatures = (await sign?.(signatures, digest, unsigned)) ?? signatures;
    return { atSeq, digest, artifact: { ...unsigned, signatures } };
  }

  /** The pin a client keeps after it verified a checkpoint. */
  function pinOf({ digest, artifact }) {
    const { stateFingerprint, durableCount, durableOrderDigest } = artifact.fingerprint;
    return {
      repoId: artifact.repoId,
      checkpointVersion: artifact.checkpointVersion,
      checkpointDigest: digest,
      activePolicyDigest: artifact.policyRef,
      refs: artifact.refs,
      durableCount,
      durableOrderDigest,
      stateFingerprint,
    };
  }

  /** The public material of every key made so far, by name and profile. */
  async function publicKeys() {
    const keys = await Promise.all(cache.values());
    return Object.fromEntries(keys.map(({ name, profile, material }) => [`${name}/${profile}`, material]).sort(([a], [b]) => (a < b ? -1 : 1)));
  }

  return { Log, bundle, bundleLines, checkpoint, delta, digestOf, items, jcs, key, logIdOf, longestValidState, must, pinOf, publicKeys, start, stateOf };
}
