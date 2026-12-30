import {
  base64UrlToBytes,
  canonicalizeJcs,
  sha256Hex,
  type BedstoneError,
  type Result,
} from "../../packages/core/dist/index.js";
import {
  BedstoneDO,
  createBedstoneWorker,
  type BedstoneEnv,
  type GcStagesResult,
  type PutBlobResponse,
  type SearchEntityKind,
  type SubmitArtifactResponse,
} from "../../packages/cloudflare/dist/index.js";
import {
  evaluateDifferentialCases,
  type DifferentialCase,
} from "../fuzz/differential-cases.js";
import { runCoreBenchSuite } from "../bench/core-bench-suite.js";

export { BedstoneDO };

const baseWorker = createBedstoneWorker();

function decodeBlobMap(
  raw: Record<string, string> | undefined,
): Record<string, Uint8Array> | undefined {
  if (!raw) return undefined;
  const out: Record<string, Uint8Array> = {};
  for (const [sha, b64] of Object.entries(raw)) {
    const res = base64UrlToBytes(b64);
    if (!res.ok) {
      throw new Error(`Invalid base64url blob for ${sha}: ${res.error.message}`);
    }
    out[sha] = res.value;
  }
  return out;
}

type BedstoneDoStub = DurableObjectStub<BedstoneDO>;

function getDoStub(env: BedstoneEnv, repoKey: string): BedstoneDoStub {
  return env.BEDSTONE_DO.get(
    env.BEDSTONE_DO.idFromName(repoKey),
  ) as unknown as BedstoneDoStub;
}

export default {
  async fetch(
    request: Request,
    env: BedstoneEnv,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);

    // ── Cross-runtime differential fuzzing endpoint (runs inside real workerd) ──
    if (request.method === "POST" && url.pathname === "/eval/diff") {
      const body = (await request.json()) as { cases: DifferentialCase[] };
      const outcomes = await evaluateDifferentialCases(body.cases);
      const canon = canonicalizeJcs(outcomes);
      if (!canon.ok) {
        return Response.json({ ok: false, error: canon.error }, { status: 500 });
      }
      return new Response(canon.value, {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }

    // ── Core microbenchmark endpoint (runs inside real workerd) ──
    if (request.method === "POST" && url.pathname === "/eval/bench-core") {
      const body = (await request.json()) as { minBatchMs?: number };
      const report = await runCoreBenchSuite(
        "workerd",
        body.minBatchMs ?? 200,
      );
      return Response.json(report);
    }

    // ── Direct DO RPC bridge for stateful fuzzing & Workers scale benchmarks ──
    if (request.method === "POST" && url.pathname === "/eval/do-rpc") {
      const body = (await request.json()) as {
        repoKey: string;
        action: string;
        token?: string;
        nowMs?: number;
        artifact?: unknown;
        rawJson?: string;
        blobs?: Record<string, string>;
        enforceClockWindow?: boolean;
        requireActivePolicyHead?: boolean;
        expectedPolicyRef?: string;
        path?: string;
        ref?: string;
        includeContent?: boolean;
        query?: string;
        kind?: SearchEntityKind;
        limit?: number;
        sha256?: string;
        bedstoneId?: string;
        sizeBytes?: number;
        bytesB64u?: string;
        items?: Array<{
          artifact: unknown;
          blobs?: Record<string, string>;
          nowMs?: number;
        }>;
        repeat?: number;
        stageDigest?: string;
        checkpointSigner?: { signerId: string; privateKey: string } | null;
      };

      const stub = getDoStub(env, body.repoKey);

      switch (body.action) {
        case "inception": {
          const res = await stub.inception({
            artifact: body.artifact,
            rawJson: body.rawJson,
            blobs: decodeBlobMap(body.blobs),
            token: body.token,
            nowMs: body.nowMs,
          });
          return Response.json(res);
        }

        case "submitArtifact": {
          const res = await stub.submitArtifact({
            artifact: body.artifact,
            rawJson: body.rawJson,
            blobs: decodeBlobMap(body.blobs),
            token: body.token,
            nowMs: body.nowMs,
            enforceClockWindow: body.enforceClockWindow,
            requireActivePolicyHead: body.requireActivePolicyHead,
            expectedPolicyRef: body.expectedPolicyRef,
          });
          return Response.json(res);
        }

        case "submitBatchSeq": {
          const items = body.items ?? [];
          const results: Array<{ ok: boolean; code?: string; digest?: string }> = [];
          for (const item of items) {
            const r = await stub.submitArtifact({
              artifact: item.artifact,
              blobs: decodeBlobMap(item.blobs),
              token: body.token,
              nowMs: item.nowMs ?? body.nowMs,
              enforceClockWindow: body.enforceClockWindow,
              requireActivePolicyHead: body.requireActivePolicyHead,
            });
            results.push(
              r.ok
                ? { ok: true, digest: r.value.digest }
                : { ok: false, code: r.error.code },
            );
          }
          return Response.json({ ok: true, results });
        }

        case "concurrentSubmit": {
          const items = body.items ?? [];
          const t0 = performance.now();
          const settled = await Promise.allSettled(
            items.map((item) =>
              stub.submitArtifact({
                artifact: item.artifact,
                blobs: decodeBlobMap(item.blobs),
                token: body.token,
                nowMs: item.nowMs ?? body.nowMs,
                enforceClockWindow: body.enforceClockWindow,
                requireActivePolicyHead: body.requireActivePolicyHead,
              }),
            ),
          );
          const elapsedMs = performance.now() - t0;
          const outcomes = settled.map((s) => {
            if (s.status === "rejected") {
              return { status: "threw", error: String(s.reason) };
            }
            const r: Result<SubmitArtifactResponse, BedstoneError> = s.value;
            return r.ok
              ? { status: "ok", seq: r.value.seq, digest: r.value.digest }
              : { status: "err", code: r.error.code, message: r.error.message };
          });
          return Response.json({ ok: true, elapsedMs, outcomes });
        }

        case "verifyAndRebuild": {
          const t0 = performance.now();
          const res = await stub.verifyAndRebuild({
            token: body.token,
            nowMs: body.nowMs,
          });
          const workerdMs = performance.now() - t0;
          if (!res.ok) {
            return Response.json({ ok: false, error: res.error, workerdMs });
          }
          const stateCanon = canonicalizeJcs(res.value.state);
          const stateSha = stateCanon.ok ? await sha256Hex(stateCanon.value) : null;
          return Response.json({
            ok: true,
            workerdMs,
            value: {
              bedstoneId: res.value.bedstoneId,
              artifactCount: res.value.artifactCount,
              divergenceDetected: res.value.divergenceDetected,
              divergentFields: res.value.divergentFields,
              rebuilt: res.value.rebuilt,
              stateSha,
            },
          });
        }

        case "gcStages": {
          const t0 = performance.now();
          const res: Result<GcStagesResult, BedstoneError> = await stub.gcStages({
            token: body.token,
            nowMs: body.nowMs,
          });
          const workerdMs = performance.now() - t0;
          return Response.json({ ...res, workerdMs });
        }

        case "exportBundle": {
          const res = await stub.exportBundle({
            token: body.token,
            nowMs: body.nowMs,
          });
          return Response.json(res);
        }

        case "getState": {
          const res = await stub.getState({
            token: body.token,
            nowMs: body.nowMs,
          });
          return Response.json(res);
        }

        case "setCheckpointSigner": {
          await stub.setCheckpointSigner(body.checkpointSigner ?? null);
          return Response.json({ ok: true });
        }

        case "getCheckpoint": {
          const res = await stub.getCheckpoint({
            token: body.token,
            nowMs: body.nowMs,
          });
          return Response.json(res);
        }

        case "getStageGates": {
          const res = await stub.getStageGates({
            stageDigest: body.stageDigest ?? "",
            ref: body.ref,
            token: body.token,
            nowMs: body.nowMs,
          });
          return Response.json(res);
        }

        case "getFile": {
          const repeat = Math.max(1, body.repeat ?? 1);
          const t0 = performance.now();
          let lastSize = 0;
          let storage: string | undefined;
          for (let i = 0; i < repeat; i++) {
            const res = await stub.getFile({
              ref: body.ref ?? "main",
              path: body.path ?? "",
              includeContent: body.includeContent ?? true,
              token: body.token,
              nowMs: body.nowMs,
            });
            if (!res.ok) return Response.json(res);
            if (res.value === null) {
              return Response.json({
                ok: false,
                error: { code: "InvalidManifest", message: "File not found" },
              });
            }
            lastSize = res.value.bytes?.byteLength ?? res.value.entry.size;
            storage = res.value.storage;
          }
          const workerdMs = performance.now() - t0;
          return Response.json({
            ok: true,
            repeat,
            workerdMs,
            size: lastSize,
            storage,
          });
        }

        case "search": {
          const repeat = Math.max(1, body.repeat ?? 1);
          const t0 = performance.now();
          let hitCount = 0;
          for (let i = 0; i < repeat; i++) {
            const res = await stub.search({
              query: body.query ?? "",
              kind: body.kind,
              ref: body.ref,
              limit: body.limit,
              token: body.token,
              nowMs: body.nowMs,
            });
            if (!res.ok) return Response.json(res);
            hitCount = res.value.hits.length;
          }
          const workerdMs = performance.now() - t0;
          return Response.json({ ok: true, repeat, workerdMs, hitCount });
        }

        case "putBlobSized": {
          const sizeBytes = body.sizeBytes ?? 1024;
          const bytes = new Uint8Array(sizeBytes);
          // Fill with deterministic unique pattern using nowMs/salt so R2 isn't short-circuited by head() cache
          const salt = (body.nowMs ?? 1) & 0xff;
          for (let i = 0; i < bytes.length; i++) {
            bytes[i] = (i * 31 + salt) & 0xff;
          }
          const t0 = performance.now();
          const res: Result<PutBlobResponse, BedstoneError> = await stub.putBlob({
            bytes,
            bedstoneId: body.bedstoneId,
            token: body.token,
            nowMs: body.nowMs,
          });
          const workerdMs = performance.now() - t0;
          return Response.json({ ...res, workerdMs });
        }

        case "getBlob": {
          const repeat = Math.max(1, body.repeat ?? 1);
          const t0 = performance.now();
          let size = 0;
          let storage = "";
          for (let i = 0; i < repeat; i++) {
            const res = await stub.getBlob({
              sha256: body.sha256 ?? "",
              token: body.token,
              nowMs: body.nowMs,
            });
            if (!res.ok) return Response.json(res);
            if (res.value === null) {
              return Response.json({
                ok: false,
                error: { code: "InvalidManifest", message: "Blob not found" },
              });
            }
            size = res.value.size;
            storage = res.value.storage;
          }
          const workerdMs = performance.now() - t0;
          return Response.json({ ok: true, repeat, workerdMs, size, storage });
        }

        default:
          return Response.json(
            { ok: false, error: { code: "InvalidManifest", message: `Unknown DO RPC action: ${body.action}` } },
            { status: 400 },
          );
      }
    }

    return baseWorker.fetch(request, env, ctx);
  },
};
