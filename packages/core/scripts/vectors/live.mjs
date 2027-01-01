import { T0 } from "../kit.mjs";
import { SECURITY_GATE, base, delegated } from "./worlds.mjs";

export async function liveVectors(suite) {
  const { kit } = suite;
  const END = T0 + 100_000;

  const aged = await base(kit, { keys: { old: { roles: ["contributor"], notAfter: END } } });
  await aged.record({}, { by: "old" });
  const delegation = await aged.delegate({ notBefore: T0, expiresAt: END });
  await aged.record({}, { by: delegated(delegation) });
  const aged2 = { name: "live-expired-history" };
  await suite.accept("live-accepts-new-key-while-old-key-expired", "The log has artifacts of a key and a delegation that have expired by nowMs, and a current key writes", aged, await aged.make("record", aged.recordBody(), { at: END + 50_000 }), END + 50_000, undefined, aged2);
  await suite.accept("neg-live-signer-window-ended-at-now", "A record signed inside the key's window and submitted after it", aged, await aged.make("record", aged.recordBody(), { by: "old", at: END }), END + 1, "KeyExpired", { ...aged2, offline: true });
  await suite.accept("live-signer-window-end-inclusive", "A record submitted at notAfter", aged, await aged.make("record", aged.recordBody(), { by: "old", at: END }), END, undefined, aged2);
  await suite.accept("neg-live-delegation-expired-at-now", "A delegated record signed inside the delegation's window and submitted at expiresAt", aged, await aged.make("record", aged.recordBody(), { by: delegated(delegation), at: END - 1 }), END, "DelegationExpired", { ...aged2, offline: true });

  const made = await aged.make("record", aged.recordBody(), { at: END + 300_000 });
  await suite.accept("live-clock-skew-boundary-300000", "signedAt is exactly 300,000 ms after nowMs", aged, made, END, undefined, aged2);
  await suite.accept("neg-live-clock-skew", "signedAt is 300,001 ms after nowMs", aged, made, END - 1, "ClockSkew", { ...aged2, offline: true });

  const voting = await base(kit, { keys: { voter: { roles: ["promoter", "approver"], notAfter: END } } });
  const rejected = await voting.stage();
  await voting.reject(rejected, { by: "voter" });
  const promotion = await voting.make("promote", await voting.promoteBody(rejected), { at: END });
  const active = { errorCode: "QuorumNotMet", reason: "active_rejection", required: 1, achieved: 0, stageDigest: rejected, unmetGates: [], nextActions: [] };
  await suite.accept("neg-live-rejecter-key-expired-rejection-still-active", "A rejection still blocks after the rejecting key's window ended by nowMs", voting, promotion, END + 1, active, { offline: active });

  const gated = await base(kit, { keys: { checker: { roles: ["approver"], approvalScopes: ["security"], notAfter: END } }, approvalGates: [SECURITY_GATE] });
  const stage = await gated.stage();
  const approval = await gated.approve(stage, { by: "checker", scope: "security" });
  await suite.accept("neg-live-approver-key-expired-at-now", "The window of the approving key ended between the promotion's signedAt and nowMs", gated, await gated.make("promote", await gated.promoteBody(stage, { approvals: [approval] }), { at: END }), END + 1, { errorCode: "QuorumNotMet", reason: "unmet_gates", required: 1, achieved: 0 }, { offline: true });

  const bare = await base(kit);
  const unseen = bare.clone();
  const numbered = await unseen.make("commit", await unseen.commitBody({ files: { 9: "nine", 10: "ten" } }));
  await suite.add("neg-live-two-blobs-unavailable", "accept", "A commit of the files 10 and 9, neither of which is available. 10 sorts first", {
    fixture: await suite.log("live-two-blobs-unavailable-log", bare),
    input: { candidate: numbered.artifact, nowMs: numbered.artifact.signedAt, verifyBlobs: true },
    expect: { errorCode: "BlobUnavailable", sha256: unseen.blob("ten").sha256 },
  });

  const brief = await base(kit);
  const short = await brief.stage({ ttlMs: 50_000 });
  const expiry = brief.get(short).signedAt + 50_000;
  await suite.accept("neg-live-promote-backdated-past-stage-ttl", "A promotion signed before the stage expired and submitted at its expiry", brief, await brief.make("promote", await brief.promoteBody(short), { at: expiry - 1 }), expiry, "BindingMismatch", { name: "live-stage-with-ttl", offline: true });
  await suite.accept("live-promote-before-stage-ttl", "The same promotion submitted one millisecond before the stage expires", brief, await brief.make("promote", await brief.promoteBody(short), { at: expiry - 1 }), expiry - 1, undefined, { name: "live-stage-with-ttl" });
}
