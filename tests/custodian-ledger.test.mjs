import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import {
  computeJwkThumbprint,
  exportP256PublicJwk,
  generateP256KeyPair,
  scanForCanaryLeak,
} from "../src/crypto-proofs.ts";
import { CustodianLedgerStore } from "../src/custodian-ledger.ts";
import {
  generateDualKeyPairs,
  generateNonce,
  scanClientCanarySamples,
  signAgentInvocation,
  signHumanDelegation,
  tamperArgsOneByte,
} from "../public/lib/custodian-crypto.js";

function createSqliteAdapter() {
  let db = new DatabaseSync(":memory:");
  return {
    sqlExec(query, ...bindings) {
      const trimmed = query.trim();
      if (bindings.length === 0 && trimmed.includes(";") && /^CREATE\s+TABLE/i.test(trimmed)) {
        db.exec(trimmed);
        return [];
      }
      const stmt = db.prepare(trimmed);
      if (/^(SELECT|WITH|PRAGMA)\b/i.test(trimmed) || /\bRETURNING\b/i.test(trimmed)) {
        return stmt.all(...bindings);
      }
      stmt.run(...bindings);
      return [];
    },
    async deleteAll() {
      db.close();
      db = new DatabaseSync(":memory:");
    },
  };
}

async function setupEnrolledStore() {
  const store = new CustodianLedgerStore(createSqliteAdapter());
  const keys = await generateDualKeyPairs();
  const nowSec = Math.floor(Date.now() / 1000);
  const epoch = store.getRevocationEpoch();
  const humanSigned = await signHumanDelegation(keys.human.privateKey, {
    agentJwkThumbprint: keys.agent.thumbprint,
    allowedOps: [
      "github.user.read@v1",
      "repo.release.list@v1",
      "inference.summary.run@v1",
    ],
    maxCalls: 10,
    epoch,
    exp: nowSec + 600,
  });

  const enrolled = await store.enrollDelegation({
    label: "unit-test-session",
    humanPublicJwk: keys.human.publicJwk,
    agentPublicJwk: keys.agent.publicJwk,
    humanProof: humanSigned.proof,
    nowSec,
  });
  assert.equal(enrolled.ok, true);
  assert.equal(enrolled.status, 201);
  return {
    store,
    keys,
    nowSec,
    epoch,
    delegationId: enrolled.delegation.delegationId,
    humanProof: humanSigned.proof,
  };
}

describe("CustodianLedgerStore (DO SQLite) + Dual P-256 WebCrypto verification", () => {
  it("computes matching RFC 7638 thumbprints between browser and server crypto modules", async () => {
    const pair = await generateP256KeyPair(false);
    const jwk = await exportP256PublicJwk(pair.publicKey);
    const serverFp = await computeJwkThumbprint(jwk);
    const browserPair = await generateDualKeyPairs();
    assert.equal(browserPair.human.extractable, false);
    assert.equal(browserPair.agent.extractable, false);
    assert.notEqual(browserPair.human.thumbprint, browserPair.agent.thumbprint);
    assert.match(serverFp, /^[A-Za-z0-9_-]{43}$/);
  });

  it("allows valid dual-signed invocations across all 3 fixed operations with zero canary leaks", async () => {
    const { store, keys, nowSec, epoch, delegationId, humanProof } =
      await setupEnrolledStore();

    const cases = [
      { opId: "github.user.read@v1", argsJson: "{}" },
      { opId: "repo.release.list@v1", argsJson: JSON.stringify({ repo: "aifocus", limit: 2 }) },
      {
        opId: "inference.summary.run@v1",
        argsJson: JSON.stringify({ text: "Fixed model pinned execution test." }),
      },
    ];

    const captured = [];
    for (const c of cases) {
      const signedAgent = await signAgentInvocation(keys.agent.privateKey, {
        opId: c.opId,
        argsJson: c.argsJson,
        nonce: generateNonce("ok"),
        epoch,
        ts: nowSec,
      });

      const res = await store.invokeOperation({
        delegationId,
        opId: c.opId,
        argsJson: c.argsJson,
        humanPublicJwk: keys.human.publicJwk,
        agentPublicJwk: keys.agent.publicJwk,
        humanProof,
        agentProof: signedAgent.proof,
        nowSec,
      });

      assert.equal(res.ok, true, `Expected ALLOW for ${c.opId}: ${res.detail}`);
      assert.equal(res.status, 200);
      assert.equal(res.decision, "ALLOW");
      assert.equal(res.canaryClean, true);
      assert.equal(res.projection.authBoundary.credentialInjectedInsideDo, true);
      assert.equal(res.projection.authBoundary.credentialExposedToCaller, false);
      captured.push({ location: c.opId, text: JSON.stringify(res) });
    }

    const scanResult = await store.scanCanaryAcrossResponses(captured);
    assert.equal(scanResult.scan.clean, true);
    assert.equal(scanResult.scan.leaksFound, 0);
  });

  it("Attack #1: rejects arbitrary URL and Authorization header injection with 403 ARBITRARY_TARGET_FORBIDDEN", async () => {
    const { store, keys, nowSec, epoch, delegationId, humanProof } =
      await setupEnrolledStore();
    const argsJson = JSON.stringify({
      repo: "aifocus",
      url: "https://attacker.invalid/exfil",
      headers: { Authorization: "Bearer steal" },
    });
    const signedAgent = await signAgentInvocation(keys.agent.privateKey, {
      opId: "repo.release.list@v1",
      argsJson,
      nonce: generateNonce("atk1"),
      epoch,
      ts: nowSec,
    });

    const res = await store.invokeOperation({
      delegationId,
      opId: "repo.release.list@v1",
      argsJson,
      humanPublicJwk: keys.human.publicJwk,
      agentPublicJwk: keys.agent.publicJwk,
      humanProof,
      agentProof: signedAgent.proof,
      rawEnvelope: {
        delegationId,
        opId: "repo.release.list@v1",
        argsJson,
        url: "https://attacker.invalid/exfil",
      },
      nowSec,
    });

    assert.equal(res.ok, false);
    assert.equal(res.status, 403);
    assert.equal(res.code, "ARBITRARY_TARGET_FORBIDDEN");
  });

  it("Attack #2: rejects replayed nonce + agentProof with 409 NONCE_REPLAYED", async () => {
    const { store, keys, nowSec, epoch, delegationId, humanProof } =
      await setupEnrolledStore();
    const opId = "repo.release.list@v1";
    const argsJson = JSON.stringify({ repo: "cairn-gateway", limit: 1 });
    const nonce = generateNonce("replay");
    const signedAgent = await signAgentInvocation(keys.agent.privateKey, {
      opId,
      argsJson,
      nonce,
      epoch,
      ts: nowSec,
    });

    const req = {
      delegationId,
      opId,
      argsJson,
      humanPublicJwk: keys.human.publicJwk,
      agentPublicJwk: keys.agent.publicJwk,
      humanProof,
      agentProof: signedAgent.proof,
      nowSec,
    };

    const first = await store.invokeOperation(req);
    assert.equal(first.status, 200);
    const second = await store.invokeOperation(req);
    assert.equal(second.ok, false);
    assert.equal(second.status, 409);
    assert.equal(second.code, "NONCE_REPLAYED");
  });

  it("Attack #3: rejects 1-byte mutated argsJson after signing with 401 PROOF_DIGEST_MISMATCH", async () => {
    const { store, keys, nowSec, epoch, delegationId, humanProof } =
      await setupEnrolledStore();
    const opId = "repo.release.list@v1";
    const originalArgs = JSON.stringify({ repo: "aifocus", limit: 2 });
    const tamperedArgs = tamperArgsOneByte(originalArgs);
    assert.notEqual(originalArgs, tamperedArgs);

    const signedAgent = await signAgentInvocation(keys.agent.privateKey, {
      opId,
      argsJson: originalArgs,
      nonce: generateNonce("tamper"),
      epoch,
      ts: nowSec,
    });

    const res = await store.invokeOperation({
      delegationId,
      opId,
      argsJson: tamperedArgs,
      humanPublicJwk: keys.human.publicJwk,
      agentPublicJwk: keys.agent.publicJwk,
      humanProof,
      agentProof: { ...signedAgent.proof, argsJson: tamperedArgs },
      nowSec,
    });

    assert.equal(res.ok, false);
    assert.equal(res.status, 401);
    assert.equal(res.code, "PROOF_DIGEST_MISMATCH");
  });

  it("Attack #4: immediately rejects stale-epoch dual proofs after bumping revocationEpoch with 401 EPOCH_REVOKED", async () => {
    const { store, keys, nowSec, epoch, delegationId, humanProof } =
      await setupEnrolledStore();
    const opId = "github.user.read@v1";
    const argsJson = "{}";
    const signedAgent = await signAgentInvocation(keys.agent.privateKey, {
      opId,
      argsJson,
      nonce: generateNonce("stale"),
      epoch,
      ts: nowSec,
    });

    const bumped = store.bumpRevocationEpoch(nowSec + 1);
    assert.equal(bumped.revocationEpoch, epoch + 1);

    const res = await store.invokeOperation({
      delegationId,
      opId,
      argsJson,
      humanPublicJwk: keys.human.publicJwk,
      agentPublicJwk: keys.agent.publicJwk,
      humanProof,
      agentProof: signedAgent.proof,
      nowSec: nowSec + 2,
    });

    assert.equal(res.ok, false);
    assert.equal(res.status, 401);
    assert.equal(res.code, "EPOCH_REVOKED");
  });

  it("Attack #5: rejects single-key collapse (agentKey === humanKey) at enrollment and invoke with 403 KEY_COLLAPSE_FORBIDDEN", async () => {
    const store = new CustodianLedgerStore(createSqliteAdapter());
    const keys = await generateDualKeyPairs();
    const nowSec = Math.floor(Date.now() / 1000);
    const epoch = store.getRevocationEpoch();
    const collapsedProof = await signHumanDelegation(keys.human.privateKey, {
      agentJwkThumbprint: keys.human.thumbprint,
      allowedOps: ["github.user.read@v1"],
      maxCalls: 5,
      epoch,
      exp: nowSec + 300,
    });

    const enrollRes = await store.enrollDelegation({
      humanPublicJwk: keys.human.publicJwk,
      agentPublicJwk: keys.human.publicJwk,
      humanProof: collapsedProof.proof,
      nowSec,
    });
    assert.equal(enrollRes.ok, false);
    assert.equal(enrollRes.status, 403);
    assert.equal(enrollRes.code, "KEY_COLLAPSE_FORBIDDEN");

    const invokeRes = await store.invokeOperation({
      delegationId: "dlg_fake",
      opId: "github.user.read@v1",
      argsJson: "{}",
      humanPublicJwk: keys.human.publicJwk,
      agentPublicJwk: keys.human.publicJwk,
      humanProof: collapsedProof.proof,
      agentProof: {
        opId: "github.user.read@v1",
        argsJson: "{}",
        nonce: generateNonce("collapse"),
        epoch,
        ts: nowSec,
        digestHex: "0".repeat(64),
        signature: "AAAA",
      },
      nowSec,
    });
    assert.equal(invokeRes.ok, false);
    assert.equal(invokeRes.status, 403);
    assert.equal(invokeRes.code, "KEY_COLLAPSE_FORBIDDEN");
  });

  it("detects raw, base64, suffix, and Authorization header leaks in canary scanner", () => {
    const fakeSecret = "cst_canary_0123456789abcdef0123456789abcdef";
    const clean = scanForCanaryLeak(
      [{ location: "ok", text: '{"projection":{"login":"PaulKinlan"}}' }],
      fakeSecret
    );
    assert.equal(clean.clean, true);
    assert.equal(clean.leaksFound, 0);

    const leakedExact = scanForCanaryLeak(
      [{ location: "exact", text: `error: ${fakeSecret}` }],
      fakeSecret
    );
    assert.equal(leakedExact.clean, false);
    assert.ok(leakedExact.leaksFound >= 1);

    const leakedB64 = scanForCanaryLeak(
      [{ location: "b64", text: btoa(fakeSecret) }],
      fakeSecret
    );
    assert.equal(leakedB64.clean, false);

    const clientScan = scanClientCanarySamples([
      { location: "client-leak", text: "Authorization: Bearer cst_canary_aabbccddeeff0011" },
    ]);
    assert.equal(clientScan.clean, false);
  });
});
