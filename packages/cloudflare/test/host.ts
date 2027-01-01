import * as core from "@bedstone/core";
import { env, runInDurableObject, SELF } from "cloudflare:test";
import { expect } from "vitest";
import { issueTokenHs256, type Scope, type TokenClaims } from "../src/tokens.js";
import type { ResourceLimits } from "../src/resources.js";
// @ts-expect-error The kit is plain JavaScript, shared with the conformance suite of core.
import { createKit } from "../../core/scripts/kit.mjs";

export { core };
export const kit = createKit(core);

/** The kit is untyped, and so are its logs. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Loose = any;

export const ORIGIN = "https://bedstone.test";
export const ALL: readonly Scope[] = ["read", "stage", "approve", "record", "promote", "telemetry"];

/** One key for each job. The kit signs with real keys made from fixed seeds. */
export const CAST = {
  founder: ["promoter", "steward"],
  deputy: ["promoter", "steward"],
  builder: ["contributor", "stage"],
  reviewer: { roles: ["approver"], approvalScopes: ["security", "legal"] },
  auditor: ["observer"],
  witness: [],
};

/** A log whose times start an hour ago, so that its artifacts pass the live clock checks. */
export function newLog({ keys = {}, ...policy }: Loose = {}, options: object = {}): Promise<Loose> {
  return kit.start({ keys: { ...CAST, ...keys }, ...policy }, { at: Date.now() - 3_600_000, ...options });
}

export function token(claims: Partial<TokenClaims>): Promise<string> {
  const now = Date.now();
  return issueTokenHs256(
    { subject: "test", scopes: ALL, issuedAt: now - 1_000, expiresAt: now + 600_000, ...claims },
    env.BEDSTONE_TOKEN_HMAC_SECRET!,
  );
}

export interface Answer {
  readonly status: number;
  readonly headers: Headers;
  readonly value: Loose;
  /** The error code, or "ok". */
  readonly code: string;
  readonly error: Loose;
}

export async function answerOf(response: Response): Promise<Answer> {
  const text = await response.text();
  const body = text.startsWith("{") ? JSON.parse(text) : {};
  const { status, headers } = response;
  return { status, headers, value: body.value, error: body.error, code: body.ok === false ? body.error.code : "ok" };
}

/** A client of one repository. */
export class Client {
  private held: Promise<string> | undefined;

  constructor(
    readonly repo: string,
    private readonly claims: Partial<TokenClaims> = { repoKey: repo },
  ) {}

  /** The same repository with another token. */
  as(claims: Partial<TokenClaims>): Client {
    return new Client(this.repo, { ...this.claims, ...claims });
  }

  async fetch(path: string, init: RequestInit = {}): Promise<Response> {
    this.held ??= token(this.claims);
    const headers = new Headers(init.headers);
    if (!headers.has("authorization")) headers.set("authorization", `Bearer ${await this.held}`);
    return SELF.fetch(`${ORIGIN}/repos/${encodeURIComponent(this.repo)}${path}`, { ...init, headers });
  }

  async get(path: string, headers: HeadersInit = {}): Promise<Answer> {
    return answerOf(await this.fetch(path, { headers }));
  }

  async post(path: string, body?: unknown): Promise<Answer> {
    const text = typeof body === "string" ? body : body === undefined ? null : JSON.stringify(body);
    return answerOf(await this.fetch(path, { method: "POST", body: text }));
  }

  async put(bytes: Uint8Array | string, path = "/blobs"): Promise<Answer> {
    return answerOf(await this.fetch(path, { method: "PUT", body: bytes as BodyInit }));
  }

  submit({ artifact }: { readonly artifact: core.Artifact }): Promise<Answer> {
    return this.post(artifact.kind === "inception" ? "/inception" : "/artifacts", kit.jcs(artifact));
  }

  async uploadAll(log: Loose): Promise<void> {
    for (const bytes of log.blobs.values()) expect((await this.put(bytes)).code).toBe("ok");
  }

  /** Sends what a log has after `from` entries, and expects the host to accept all of it under the same `seq`. */
  async follow(log: Loose, from = 0): Promise<void> {
    await this.uploadAll(log);
    for (const entry of log.entries.slice(from)) {
      const answer = await this.submit(entry);
      expect([answer.code, answer.error?.message], `${entry.seq} ${entry.artifact.kind}`).toEqual(["ok", undefined]);
      expect(answer.value).toMatchObject({ digest: entry.digest, seq: entry.seq });
    }
  }

  get stub(): DurableObjectStub {
    return env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(this.repo));
  }

  inside<T>(work: (host: Loose, state: DurableObjectState) => T | Promise<T>): Promise<T> {
    return runInDurableObject(this.stub, work as (host: DurableObject, state: DurableObjectState) => T | Promise<T>);
  }

  setLimits(limits: Partial<ResourceLimits>): Promise<void> {
    return this.inside((host) => void Object.assign(host.limits, limits));
  }
}

/** The state fingerprint that core computes from the log alone. */
export async function fingerprintOf(log: Loose): Promise<string> {
  return core.computeStateFingerprint(await kit.stateOf(log)).stateFingerprint;
}

/** A key made here and not by the kit, as a kit key handle and as an entry of `BEDSTONE_CHECKPOINT_KEYS`. */
export async function checkpointKey(keyId: string, type: "ed25519" | "ml-dsa-65"): Promise<Loose> {
  const algorithm = { name: type === "ed25519" ? "Ed25519" : "ML-DSA-65" };
  const pair = (await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"])) as CryptoKeyPair;
  const format = (type === "ed25519" ? "raw" : "raw-public") as "raw";
  const publicKey = core.bytesToBase64Url(new Uint8Array((await crypto.subtle.exportKey(format, pair.publicKey)) as ArrayBuffer));
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
  return {
    handle: { material: { type, publicKey } },
    config: { keyId, type, privateKey: core.bytesToBase64Url(pkcs8) },
  };
}
