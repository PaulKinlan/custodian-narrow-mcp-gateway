// Dedicated Custodian Worker with CSP Self-Check (modeled on port-authority/sites/router/call-worker.js).
//
// Served at /workers/secret-custodian.js with:
//   Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'
//
// Before holding a non-extractable AgentSessionKey or executing secret-bound
// MCP invocations, this worker intentionally issues a cross-origin fetch that
// MUST be blocked by its own Worker CSP and inspects event.originalPolicy from
// the resulting securitypolicyviolation event.

import { signAgentInvocation } from "/lib/custodian-crypto.js";

const EXPECTED_CSP = "default-src 'none'; script-src 'self'; connect-src 'self'";
const SELF_CHECK_URL =
  "https://example.invalid/csp-self-check-expected-to-be-blocked-external";

function normalizePolicy(policy) {
  return String(policy || "")
    .replace(/\s+/g, " ")
    .replace(/\s*;\s*/g, "; ")
    .replace(/;\s*$/g, "")
    .trim();
}

function runCspSelfCheck() {
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve({
        violated: false,
        originalPolicy: null,
        blockedUri: null,
        effectiveDirective: null,
        reason: "Timed out waiting for securitypolicyviolation event.",
      });
    }, 1500);

    const onViolation = (event) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        violated: true,
        originalPolicy: event.originalPolicy || null,
        blockedUri: event.blockedURI || null,
        effectiveDirective: event.effectiveDirective || null,
        reason: "CSP blocked cross-origin self-check fetch.",
      });
    };

    self.addEventListener("securitypolicyviolation", onViolation, { once: true });

    fetch(SELF_CHECK_URL, { mode: "cors", cache: "no-store" })
      .then(() => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        self.removeEventListener("securitypolicyviolation", onViolation);
        resolve({
          violated: false,
          originalPolicy: null,
          blockedUri: SELF_CHECK_URL,
          effectiveDirective: null,
          reason: "Cross-origin self-check fetch unexpectedly succeeded.",
        });
      })
      .catch(() => {
        // When CSP blocks the fetch, browsers fire securitypolicyviolation AND reject the fetch promise.
        // Wait briefly so the violation event handler settles first; if no violation fired,
        // the fetch failed at the network/DNS layer under a permissive or missing CSP.
        setTimeout(() => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          self.removeEventListener("securitypolicyviolation", onViolation);
          resolve({
            violated: false,
            originalPolicy: null,
            blockedUri: SELF_CHECK_URL,
            effectiveDirective: null,
            reason:
              "Fetch failed at network/DNS without triggering securitypolicyviolation (permissive or absent Worker CSP).",
          });
        }, 120);
      });
  });
}

let isFit = false;
let agentPrivateKey = null;

async function verifyWorkerFitness() {
  const probe = await runCspSelfCheck();
  const normalizedObserved = normalizePolicy(probe.originalPolicy);
  const normalizedExpected = normalizePolicy(EXPECTED_CSP);
  const fit = probe.violated && normalizedObserved === normalizedExpected;
  isFit = fit;

  const report = {
    t: fit ? "fit" : "unfit",
    fit,
    scriptPath: self.location.pathname,
    expectedPolicy: normalizedExpected,
    observedPolicy: normalizedObserved || null,
    blockedUri: probe.blockedUri,
    effectiveDirective: probe.effectiveDirective,
    why: fit
      ? "Worker CSP matches exact locked policy; cross-origin exfiltration blocked by browser."
      : probe.violated
        ? `Worker held to unexpected policy: "${normalizedObserved}" (expected "${normalizedExpected}"). Secret operations refused.`
        : `${probe.reason} Secret operations refused.`,
  };
  return report;
}

const initialReport = await verifyWorkerFitness();
self.postMessage(initialReport);

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  const reqId = msg.reqId || null;

  if (msg.type === "RUN_SELF_CHECK") {
    const report = await verifyWorkerFitness();
    self.postMessage({ type: "SELF_CHECK_RESULT", reqId, report });
    return;
  }

  if (msg.type === "LOAD_AGENT_KEY") {
    if (!isFit) {
      self.postMessage({
        type: "ERROR",
        reqId,
        code: "WORKER_CSP_UNFIT",
        detail: "Worker failed CSP self-check and refuses to hold AgentSessionKey.",
      });
      return;
    }
    agentPrivateKey = msg.agentPrivateKey || null;
    self.postMessage({
      type: "AGENT_KEY_LOADED",
      reqId,
      ok: Boolean(agentPrivateKey),
      extractable: agentPrivateKey ? agentPrivateKey.extractable : null,
    });
    return;
  }

  if (msg.type === "SIGN_AND_INVOKE_MCP") {
    if (!isFit) {
      self.postMessage({
        type: "INVOKE_RESULT",
        reqId,
        ok: false,
        status: 403,
        code: "WORKER_CSP_UNFIT",
        detail: "Worker CSP self-check failed; refusing to execute secret-bound operation.",
      });
      return;
    }
    if (!agentPrivateKey) {
      self.postMessage({
        type: "INVOKE_RESULT",
        reqId,
        ok: false,
        status: 400,
        code: "AGENT_KEY_NOT_LOADED",
        detail: "AgentSessionKey has not been loaded into the custodian worker.",
      });
      return;
    }

    try {
      const signed = await signAgentInvocation(agentPrivateKey, {
        opId: msg.opId,
        argsJson: msg.argsJson,
        nonce: msg.nonce,
        epoch: msg.epoch,
        ts: msg.ts,
      });
      const rpcBody = {
        jsonrpc: "2.0",
        id: msg.rpcId || 1,
        method: "tools/call",
        params: {
          name: "invoke_operation",
          arguments: {
            delegationId: msg.delegationId,
            opId: msg.opId,
            argsJson: msg.argsJson,
            humanPublicJwk: msg.humanPublicJwk,
            agentPublicJwk: msg.agentPublicJwk,
            humanProof: msg.humanProof,
            agentProof: signed.proof,
          },
        },
      };
      const res = await fetch("/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Custodian-Session": String(msg.sessionId || "custodian-default"),
        },
        body: JSON.stringify(rpcBody),
      });
      const text = await res.text();
      const headers = {};
      for (const [k, v] of res.headers.entries()) {
        headers[k] = v;
      }
      self.postMessage({
        type: "INVOKE_RESULT",
        reqId,
        ok: res.ok,
        status: res.status,
        headers,
        bodyText: text,
        rpcRequest: rpcBody,
        agentProof: signed.proof,
        canonicalAgentString: signed.canonical,
      });
    } catch (err) {
      self.postMessage({
        type: "INVOKE_RESULT",
        reqId,
        ok: false,
        status: 500,
        code: "WORKER_FETCH_ERROR",
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }
});
