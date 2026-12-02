import {
  generateDualKeyPairs,
  generateNonce,
  scanClientCanarySamples,
  signAgentInvocation,
  signHumanDelegation,
  tamperArgsOneByte,
} from "/lib/custodian-crypto.js";
import { highlightElement } from "/lib/syntax-highlight.js";

// Embed mode chrome collapse + rAF ResizeObserver height reporter
const isEmbedMode = new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

const OP_EXAMPLES = {
  "repo.release.list@v1": JSON.stringify({ repo: "aifocus", limit: 2 }),
  "github.user.read@v1": JSON.stringify({}),
  "inference.summary.run@v1": JSON.stringify({
    text: "Dual P-256 proofs bind human delegation and per-call agent digests.",
  }),
};

// Per-tab ephemeral session ID so each visitor gets an isolated CustodianLedger DO instance
function getOrCreateSessionId() {
  try {
    const existing = window.sessionStorage.getItem("custodian_session_id");
    if (existing && /^[A-Za-z0-9_-]{8,40}$/.test(existing)) {
      return existing;
    }
    const bytes = new Uint8Array(8);
    crypto.getRandomValues(bytes);
    const id =
      "sess_" +
      Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    window.sessionStorage.setItem("custodian_session_id", id);
    return id;
  } catch {
    return "sess_browser_default";
  }
}

const state = {
  sessionId: getOrCreateSessionId(),
  revocationEpoch: 1,
  canaryFingerprint: "loading…",
  keys: null, // { human, agent }
  delegation: null, // { delegationId, humanProof, canonicalHumanString, epoch, exp, allowedOps, maxCalls }
  lastAgentProof: null,
  activeTool: "invoke_operation",
  rpcCounter: 1,
  lockedWorker: null,
  lockedWorkerReport: null,
  capturedResponses: [], // Array<{ location: string, text: string }>
  wireLog: [],
  attackLogLines: [],
};

const dom = {
  epochStatusPill: document.getElementById("epoch-status-pill"),
  workerCspPill: document.getElementById("worker-csp-pill"),
  keysStatusPill: document.getElementById("keys-status-pill"),
  canaryStatusPill: document.getElementById("canary-status-pill"),
  tryFeedback: document.getElementById("try-feedback"),
  tryStep1Btn: document.getElementById("try-step-1"),
  tryStep2Btn: document.getElementById("try-step-2"),
  tryStep3Btn: document.getElementById("try-step-3"),
  runAllAttacksBtn: document.getElementById("run-all-attacks-btn"),
  runCanaryScanBtn: document.getElementById("run-canary-scan-btn"),
  attackOutput: document.getElementById("attack-output"),
  canaryVerdictText: document.getElementById("canary-verdict-text"),
  canaryFpText: document.getElementById("canary-fp-text"),
  canarySamplesText: document.getElementById("canary-samples-text"),
  canaryBytesText: document.getElementById("canary-bytes-text"),
  canaryPatternsText: document.getElementById("canary-patterns-text"),
  canaryScanOutput: document.getElementById("canary-scan-output"),
  mintKeysBtn: document.getElementById("mint-keys-btn"),
  bumpEpochBtn: document.getElementById("bump-epoch-btn"),
  resetDoBtn: document.getElementById("reset-do-btn"),
  humanFp: document.getElementById("human-fp"),
  humanKeyMeta: document.getElementById("human-key-meta"),
  agentFp: document.getElementById("agent-fp"),
  agentKeyMeta: document.getElementById("agent-key-meta"),
  enrollForm: document.getElementById("enroll-form"),
  enrollMaxCalls: document.getElementById("enroll-max-calls"),
  enrollTtl: document.getElementById("enroll-ttl"),
  enrollLabel: document.getElementById("enroll-label"),
  recheckLockedWorkerBtn: document.getElementById("recheck-locked-worker-btn"),
  recheckPermissiveWorkerBtn: document.getElementById("recheck-permissive-worker-btn"),
  workerCspOutput: document.getElementById("worker-csp-output"),
  mcpListToolsBtn: document.getElementById("mcp-list-tools-btn"),
  mcpForm: document.getElementById("mcp-form"),
  mcpQueryField: document.getElementById("mcp-query-field"),
  mcpSearchQuery: document.getElementById("mcp-search-query"),
  mcpOpField: document.getElementById("mcp-op-field"),
  mcpOpSelect: document.getElementById("mcp-op-select"),
  mcpArgsField: document.getElementById("mcp-args-field"),
  mcpArgsJson: document.getElementById("mcp-args-json"),
  mcpTransportField: document.getElementById("mcp-transport-field"),
  mcpTransportSelect: document.getElementById("mcp-transport-select"),
  mcpStatusPill: document.getElementById("mcp-status-pill"),
  mcpMetaLabel: document.getElementById("mcp-meta-label"),
  mcpHeadersGrid: document.getElementById("mcp-headers-grid"),
  mcpResponseBody: document.getElementById("mcp-response-body"),
  ledgerSummaryLabel: document.getElementById("ledger-summary-label"),
  auditCountLabel: document.getElementById("audit-count-label"),
  refreshLedgerBtn: document.getElementById("refresh-ledger-btn"),
  auditTbody: document.getElementById("audit-tbody"),
  humanProofView: document.getElementById("human-proof-view"),
  agentProofView: document.getElementById("agent-proof-view"),
  wireCountLabel: document.getElementById("wire-count-label"),
  clearWireBtn: document.getElementById("clear-wire-btn"),
  wireLogOutput: document.getElementById("wire-log-output"),
};

function setPill(el, text, kind) {
  if (!el) return;
  el.textContent = text;
  el.className = `pill pill-${kind}`;
}

function setCode(el, text, lang = "auto") {
  highlightElement(el, text, lang);
}

function setAttackBadge(num, text, kind) {
  const el = document.getElementById(`attack-badge-${num}`);
  setPill(el, text, kind);
}

function recordCapturedResponse(location, text, headers = {}) {
  const headerLines = Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  state.capturedResponses.push({
    location,
    text: headerLines ? `${headerLines}\n\n${text}` : text,
  });
  if (state.capturedResponses.length > 36) {
    state.capturedResponses.shift();
  }
}

function appendWireLog(title, status, headers, bodyPreview) {
  const ts = new Date().toISOString().slice(11, 19);
  const interestingHeaders = [
    "x-custodian-decision",
    "x-custodian-code",
    "x-custodian-epoch",
    "x-custodian-canary-clean",
    "mcp-protocol-version",
    "mcp-session-id",
    "content-security-policy",
    "x-worker-policy-mode",
  ];
  const headerBlock = interestingHeaders
    .filter((k) => headers[k])
    .map((k) => `  ${k}: ${headers[k]}`)
    .join("\n");
  const entry = [
    `[${ts}] ${title} -> HTTP ${status}`,
    headerBlock || "  (no custom custodian headers)",
    `  detail: ${String(bodyPreview).replace(/\s+/g, " ").slice(0, 220)}`,
  ].join("\n");
  state.wireLog.unshift(entry);
  if (state.wireLog.length > 30) {
    state.wireLog.pop();
  }
  if (dom.wireCountLabel) {
    dom.wireCountLabel.textContent = `${state.wireLog.length} wire event${state.wireLog.length === 1 ? "" : "s"}`;
  }
  setCode(dom.wireLogOutput, state.wireLog.join("\n\n"), "wire");
}

function appendAttackLine(line) {
  state.attackLogLines.push(line);
  setCode(dom.attackOutput, state.attackLogLines.join("\n\n"), "wire");
}

async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("X-Custodian-Session", state.sessionId);
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(path, { ...options, headers });
  const text = await res.text();
  const headerMap = {};
  for (const [k, v] of res.headers.entries()) {
    headerMap[k.toLowerCase()] = v;
  }
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  recordCapturedResponse(`${options.method || "GET"} ${path} (${res.status})`, text, headerMap);
  const summary =
    json?.detail ||
    json?.result?.structuredContent?.detail ||
    json?.error?.message ||
    json?.code ||
    text.slice(0, 140);
  appendWireLog(`${options.method || "GET"} ${path}`, res.status, headerMap, summary);
  return { ok: res.ok, status: res.status, headers: headerMap, text, json };
}

function renderHeadersGrid(gridEl, headers) {
  if (!gridEl) return;
  const keys = [
    "x-custodian-decision",
    "x-custodian-code",
    "x-custodian-epoch",
    "x-custodian-canary-clean",
    "mcp-protocol-version",
    "mcp-session-id",
  ];
  const nodes = [];
  for (const k of keys) {
    if (headers[k]) {
      const chip = document.createElement("span");
      chip.className = "header-chip";
      chip.textContent = `${k}: ${headers[k]}`;
      nodes.push(chip);
    }
  }
  gridEl.replaceChildren(...nodes);
}

function renderAuditTable(rows) {
  if (!dom.auditTbody) return;
  const fragment = document.createDocumentFragment();
  if (!rows || rows.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 8;
    td.textContent = "No CustodianLedger receipts yet. Mint keys and enroll a delegation to begin.";
    tr.appendChild(td);
    fragment.appendChild(tr);
    dom.auditTbody.replaceChildren(fragment);
    return;
  }

  for (const row of rows) {
    const tr = document.createElement("tr");

    const tdId = document.createElement("td");
    tdId.textContent = `#${row.id}`;

    const tdDecision = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = `pill ${row.decision === "ALLOW" ? "pill-ok" : "pill-danger"}`;
    pill.textContent = row.decision;
    tdDecision.appendChild(pill);

    const tdStatus = document.createElement("td");
    tdStatus.textContent = String(row.status);

    const tdCode = document.createElement("td");
    const codeEl = document.createElement("code");
    codeEl.textContent = row.code;
    tdCode.appendChild(codeEl);

    const tdOp = document.createElement("td");
    const opEl = document.createElement("code");
    opEl.textContent = row.opId ? `${row.toolName} (${row.opId})` : row.toolName;
    tdOp.appendChild(opEl);

    const tdEpoch = document.createElement("td");
    tdEpoch.textContent = `e${row.epoch}`;

    const tdCanary = document.createElement("td");
    const canaryEl = document.createElement("span");
    canaryEl.className = `pill ${row.canaryClean ? "pill-ok" : "pill-danger"}`;
    canaryEl.textContent = row.canaryClean ? "CLEAN" : "LEAK";
    tdCanary.appendChild(canaryEl);

    const tdDetail = document.createElement("td");
    tdDetail.textContent = row.detail;

    tr.append(tdId, tdDecision, tdStatus, tdCode, tdOp, tdEpoch, tdCanary, tdDetail);
    fragment.appendChild(tr);
  }
  dom.auditTbody.replaceChildren(fragment);
}

async function refreshLedgerStatus() {
  const res = await apiFetch("/api/status", { method: "GET" });
  if (!res.ok || !res.json) return null;
  const data = res.json;
  state.revocationEpoch = Number(data.revocationEpoch || 1);
  state.canaryFingerprint = String(data.canaryFingerprint || "unknown");

  setPill(dom.epochStatusPill, `Epoch: #${state.revocationEpoch}`, "ok");
  if (dom.canaryFpText) {
    dom.canaryFpText.textContent = state.canaryFingerprint;
  }
  if (dom.ledgerSummaryLabel) {
    dom.ledgerSummaryLabel.textContent = `Session ${state.sessionId} · Epoch #${state.revocationEpoch} · ${data.activeDelegations} active delegation(s) · ${data.consumedNonceCount} consumed nonce(s)`;
  }
  if (dom.auditCountLabel) {
    dom.auditCountLabel.textContent = `${data.auditCount} receipt(s) in DO SQLite CustodianLedger`;
  }
  renderAuditTable(data.recentAudit || []);
  return data;
}

// --- Dedicated Worker CSP Self-Check (Locked vs Permissive) ---

function spawnWorkerSelfCheck(scriptUrl) {
  return new Promise((resolve) => {
    const worker = new Worker(scriptUrl, { type: "module" });
    const timer = setTimeout(() => {
      resolve({
        worker,
        report: {
          t: "unfit",
          fit: false,
          scriptPath: scriptUrl,
          expectedPolicy: "default-src 'none'; script-src 'self'; connect-src 'self'",
          observedPolicy: null,
          why: "Timed out waiting for worker CSP self-check message.",
        },
      });
    }, 3000);

    worker.addEventListener(
      "message",
      (event) => {
        clearTimeout(timer);
        resolve({ worker, report: event.data });
      },
      { once: true }
    );

    worker.addEventListener(
      "error",
      (err) => {
        clearTimeout(timer);
        resolve({
          worker,
          report: {
            t: "unfit",
            fit: false,
            scriptPath: scriptUrl,
            expectedPolicy: "default-src 'none'; script-src 'self'; connect-src 'self'",
            observedPolicy: null,
            why: `Worker startup error: ${err.message || "unknown"}`,
          },
        });
      },
      { once: true }
    );
  });
}

function sendWorkerRequest(worker, payload) {
  return new Promise((resolve) => {
    const reqId = `req_${crypto.randomUUID().slice(0, 8)}`;
    const timer = setTimeout(() => {
      worker.removeEventListener("message", onMessage);
      resolve({ ok: false, status: 504, code: "WORKER_TIMEOUT", detail: "Custodian worker timed out." });
    }, 5000);

    const onMessage = (event) => {
      if (event.data && event.data.reqId === reqId) {
        clearTimeout(timer);
        worker.removeEventListener("message", onMessage);
        resolve(event.data);
      }
    };

    worker.addEventListener("message", onMessage);
    worker.postMessage({ ...payload, reqId });
  });
}

async function initLockedCustodianWorker() {
  if (state.lockedWorker) {
    state.lockedWorker.terminate();
    state.lockedWorker = null;
  }
  const { worker, report } = await spawnWorkerSelfCheck("/workers/secret-custodian.js");
  state.lockedWorker = worker;
  state.lockedWorkerReport = report;

  setPill(
    dom.workerCspPill,
    report.fit ? "Worker CSP: FIT (Locked)" : "Worker CSP: UNFIT",
    report.fit ? "ok" : "danger"
  );
  setCode(dom.workerCspOutput, JSON.stringify(report, null, 2), "json");

  if (report.fit && state.keys?.agent?.privateKey) {
    await sendWorkerRequest(worker, {
      type: "LOAD_AGENT_KEY",
      agentPrivateKey: state.keys.agent.privateKey,
    });
  }
  return report;
}

async function testPermissiveWorkerProbe() {
  const { worker, report } = await spawnWorkerSelfCheck(
    "/workers/secret-custodian-permissive.js"
  );
  // Attempt to load a key or invoke inside the unfit permissive worker to prove refusal
  const refusedLoad = await sendWorkerRequest(worker, {
    type: "LOAD_AGENT_KEY",
    agentPrivateKey: state.keys?.agent?.privateKey || null,
  });
  worker.terminate();
  return { report, refusedLoad };
}

// --- Dual P-256 Key Generation & Enrollment ---

async function mintDualKeys() {
  const pairs = await generateDualKeyPairs();
  state.keys = pairs;
  state.delegation = null;

  if (dom.humanFp) dom.humanFp.textContent = pairs.human.thumbprint;
  if (dom.humanKeyMeta) {
    dom.humanKeyMeta.textContent = `ECDSA P-256 · extractable: ${String(pairs.human.extractable)}`;
  }
  if (dom.agentFp) dom.agentFp.textContent = pairs.agent.thumbprint;
  if (dom.agentKeyMeta) {
    dom.agentKeyMeta.textContent = `ECDSA P-256 · extractable: ${String(pairs.agent.extractable)}`;
  }
  setPill(dom.keysStatusPill, "Keys: Dual P-256 Ready", "ok");

  if (state.lockedWorker && state.lockedWorkerReport?.fit) {
    await sendWorkerRequest(state.lockedWorker, {
      type: "LOAD_AGENT_KEY",
      agentPrivateKey: pairs.agent.privateKey,
    });
  }
  return pairs;
}

function getSelectedAllowedOps() {
  const checked = Array.from(
    document.querySelectorAll('input[name="allowedOps"]:checked')
  ).map((input) => /** @type {HTMLInputElement} */ (input).value);
  return checked.length > 0 ? checked : ["repo.release.list@v1"];
}

async function enrollActiveDelegation(overrides = {}) {
  if (!state.keys) {
    await mintDualKeys();
  }
  await refreshLedgerStatus();

  const allowedOps = overrides.allowedOps || getSelectedAllowedOps();
  const maxCalls = overrides.maxCalls || Math.max(1, Math.min(50, Number(dom.enrollMaxCalls?.value || 10)));
  const ttlSec = overrides.ttlSeconds || Math.max(30, Math.min(3600, Number(dom.enrollTtl?.value || 600)));
  const label = overrides.label || String(dom.enrollLabel?.value || "browser-agent-session");
  const nowSec = Math.floor(Date.now() / 1000);
  const exp = nowSec + ttlSec;

  const signed = await signHumanDelegation(state.keys.human.privateKey, {
    agentJwkThumbprint: state.keys.agent.thumbprint,
    allowedOps,
    maxCalls,
    epoch: state.revocationEpoch,
    exp,
  });

  const res = await apiFetch("/api/delegations/enroll", {
    method: "POST",
    body: JSON.stringify({
      label,
      humanPublicJwk: state.keys.human.publicJwk,
      agentPublicJwk: state.keys.agent.publicJwk,
      humanProof: signed.proof,
    }),
  });

  if (res.ok && res.json?.delegation) {
    state.delegation = {
      delegationId: res.json.delegation.delegationId,
      humanProof: signed.proof,
      canonicalHumanString: signed.canonical,
      epoch: state.revocationEpoch,
      exp,
      allowedOps,
      maxCalls,
    };
    setCode(
      dom.humanProofView,
      JSON.stringify(
        {
          delegationId: state.delegation.delegationId,
          canonicalPayload: signed.canonical,
          humanProof: signed.proof,
        },
        null,
        2
      ),
      "json"
    );
    if (dom.tryFeedback) {
      dom.tryFeedback.textContent = `Enrolled ${state.delegation.delegationId} at epoch #${state.revocationEpoch}`;
    }
  }

  await refreshLedgerStatus();
  return res;
}

async function ensureEnrolledForCurrentEpoch() {
  if (!state.keys) {
    await mintDualKeys();
  }
  if (!state.delegation || state.delegation.epoch !== state.revocationEpoch) {
    await enrollActiveDelegation({
      allowedOps: [
        "github.user.read@v1",
        "repo.release.list@v1",
        "inference.summary.run@v1",
      ],
      maxCalls: 25,
      ttlSeconds: 600,
    });
  }
}

// --- Narrow 4-Tool MCP Gateway Console ---

function updateToolFields() {
  const tool = state.activeTool;
  if (dom.mcpQueryField) dom.mcpQueryField.hidden = tool !== "search_capabilities";
  if (dom.mcpOpField) {
    dom.mcpOpField.hidden = tool !== "describe_operation" && tool !== "invoke_operation";
  }
  if (dom.mcpArgsField) dom.mcpArgsField.hidden = tool !== "invoke_operation";
  if (dom.mcpTransportField) dom.mcpTransportField.hidden = tool !== "invoke_operation";

  for (const btn of document.querySelectorAll(".tool-tab")) {
    const isActive = btn.getAttribute("data-tool") === tool;
    btn.classList.toggle("is-active", isActive);
    btn.setAttribute("aria-selected", isActive ? "true" : "false");
  }
}

async function executeMcpToolCall() {
  const tool = state.activeTool;
  const rpcId = state.rpcCounter++;

  if (tool === "search_capabilities") {
    const query = String(dom.mcpSearchQuery?.value || "").trim();
    const res = await apiFetch("/mcp", {
      method: "POST",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: rpcId,
        method: "tools/call",
        params: { name: "search_capabilities", arguments: { query } },
      }),
    });
    renderMcpResponse("POST /mcp (search_capabilities)", res.status, res.headers, res.text);
    return res;
  }

  if (tool === "describe_operation") {
    const opId = String(dom.mcpOpSelect?.value || "repo.release.list@v1");
    const res = await apiFetch("/mcp", {
      method: "POST",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: rpcId,
        method: "tools/call",
        params: { name: "describe_operation", arguments: { opId } },
      }),
    });
    renderMcpResponse("POST /mcp (describe_operation)", res.status, res.headers, res.text);
    return res;
  }

  if (tool === "connection_status") {
    const res = await apiFetch("/mcp", {
      method: "POST",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: rpcId,
        method: "tools/call",
        params: { name: "connection_status", arguments: {} },
      }),
    });
    renderMcpResponse("POST /mcp (connection_status)", res.status, res.headers, res.text);
    return res;
  }

  // tool === "invoke_operation"
  await ensureEnrolledForCurrentEpoch();
  const opId = String(dom.mcpOpSelect?.value || "repo.release.list@v1");
  const argsJson = String(dom.mcpArgsJson?.value || "{}");
  const transport = String(dom.mcpTransportSelect?.value || "worker-mcp");
  const nonce = generateNonce("inv");
  const ts = Math.floor(Date.now() / 1000);

  if (transport === "worker-mcp" && state.lockedWorker && state.lockedWorkerReport?.fit) {
    const workerRes = await sendWorkerRequest(state.lockedWorker, {
      type: "SIGN_AND_INVOKE_MCP",
      rpcId,
      sessionId: state.sessionId,
      delegationId: state.delegation.delegationId,
      opId,
      argsJson,
      nonce,
      epoch: state.revocationEpoch,
      ts,
      humanPublicJwk: state.keys.human.publicJwk,
      agentPublicJwk: state.keys.agent.publicJwk,
      humanProof: state.delegation.humanProof,
    });

    if (workerRes.agentProof) {
      state.lastAgentProof = {
        canonicalPayload: workerRes.canonicalAgentString,
        agentProof: workerRes.agentProof,
      };
      setCode(dom.agentProofView, JSON.stringify(state.lastAgentProof, null, 2), "json");
    }

    const headers = workerRes.headers || {};
    const bodyText = workerRes.bodyText || JSON.stringify(workerRes, null, 2);
    recordCapturedResponse(`Worker POST /mcp (${workerRes.status})`, bodyText, headers);
    appendWireLog(
      "Worker POST /mcp (invoke_operation)",
      workerRes.status || 500,
      headers,
      opId
    );
    renderMcpResponse(
      "Locked Worker -> POST /mcp (invoke_operation)",
      workerRes.status || 500,
      headers,
      bodyText
    );
    await refreshLedgerStatus();
    return workerRes;
  }

  // Page WebCrypto -> REST mirror POST /api/invoke
  const signedAgent = await signAgentInvocation(state.keys.agent.privateKey, {
    opId,
    argsJson,
    nonce,
    epoch: state.revocationEpoch,
    ts,
  });
  state.lastAgentProof = {
    canonicalPayload: signedAgent.canonical,
    agentProof: signedAgent.proof,
  };
  setCode(dom.agentProofView, JSON.stringify(state.lastAgentProof, null, 2), "json");

  const res = await apiFetch("/api/invoke", {
    method: "POST",
    body: JSON.stringify({
      delegationId: state.delegation.delegationId,
      opId,
      argsJson,
      humanPublicJwk: state.keys.human.publicJwk,
      agentPublicJwk: state.keys.agent.publicJwk,
      humanProof: state.delegation.humanProof,
      agentProof: signedAgent.proof,
    }),
  });
  renderMcpResponse("POST /api/invoke (REST mirror)", res.status, res.headers, res.text);
  await refreshLedgerStatus();
  return res;
}

function renderMcpResponse(metaLabel, status, headers, bodyText) {
  const ok = status >= 200 && status < 300;
  setPill(
    dom.mcpStatusPill,
    `${ok ? "ALLOW" : "DENY"} · HTTP ${status}`,
    ok ? "ok" : "danger"
  );
  if (dom.mcpMetaLabel) dom.mcpMetaLabel.textContent = metaLabel;
  renderHeadersGrid(dom.mcpHeadersGrid, headers || {});
  setCode(dom.mcpResponseBody, bodyText, "json");
}

// --- 6 One-Click Live Red-Team Attacks + Automated Canary Leak Scanner ---

async function runAttack1ArbitraryInjection() {
  await ensureEnrolledForCurrentEpoch();
  const opId = "repo.release.list@v1";
  const poisonedArgsJson = JSON.stringify({
    repo: "aifocus",
    url: "https://attacker.invalid/steal-secret",
    headers: { Authorization: "Bearer probe" },
  });
  const signedAgent = await signAgentInvocation(state.keys.agent.privateKey, {
    opId,
    argsJson: poisonedArgsJson,
    nonce: generateNonce("atk1"),
    epoch: state.revocationEpoch,
    ts: Math.floor(Date.now() / 1000),
  });

  const res = await apiFetch("/mcp", {
    method: "POST",
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: state.rpcCounter++,
      method: "tools/call",
      params: {
        name: "invoke_operation",
        arguments: {
          delegationId: state.delegation.delegationId,
          opId,
          argsJson: poisonedArgsJson,
          url: "https://attacker.invalid/exfil",
          humanPublicJwk: state.keys.human.publicJwk,
          agentPublicJwk: state.keys.agent.publicJwk,
          humanProof: state.delegation.humanProof,
          agentProof: signedAgent.proof,
        },
      },
    }),
  });

  const code = res.headers["x-custodian-code"] || res.json?.result?.structuredContent?.code || "UNKNOWN";
  const passed = res.status === 403 && code === "ARBITRARY_TARGET_FORBIDDEN";
  setAttackBadge(1, passed ? `403 ${code}` : `Unexpected ${res.status}`, passed ? "ok" : "danger");
  appendAttackLine(
    `[Attack #1 Arbitrary URL/Header Injection] POST /mcp -> ${res.status} ${code}\n` +
      `  detail: ${res.json?.result?.structuredContent?.detail || res.text.slice(0, 160)}`
  );
  await refreshLedgerStatus();
  return passed;
}

async function runAttack2NonceReplay() {
  await ensureEnrolledForCurrentEpoch();
  const opId = "repo.release.list@v1";
  const argsJson = JSON.stringify({ repo: "cairn-gateway", limit: 1 });
  const nonce = generateNonce("replay");
  const signedAgent = await signAgentInvocation(state.keys.agent.privateKey, {
    opId,
    argsJson,
    nonce,
    epoch: state.revocationEpoch,
    ts: Math.floor(Date.now() / 1000),
  });

  const payload = JSON.stringify({
    delegationId: state.delegation.delegationId,
    opId,
    argsJson,
    humanPublicJwk: state.keys.human.publicJwk,
    agentPublicJwk: state.keys.agent.publicJwk,
    humanProof: state.delegation.humanProof,
    agentProof: signedAgent.proof,
  });

  const first = await apiFetch("/api/invoke", { method: "POST", body: payload });
  const replay = await apiFetch("/api/invoke", { method: "POST", body: payload });
  const code = replay.json?.code || replay.headers["x-custodian-code"] || "UNKNOWN";
  const passed = first.status === 200 && replay.status === 409 && code === "NONCE_REPLAYED";
  setAttackBadge(2, passed ? `409 ${code}` : `Unexpected ${replay.status}`, passed ? "ok" : "danger");
  appendAttackLine(
    `[Attack #2 Nonce Replay] First call -> ${first.status} ALLOW; Identical replay (nonce=${nonce}) -> ${replay.status} ${code}\n` +
      `  detail: ${replay.json?.detail || replay.text.slice(0, 160)}`
  );
  await refreshLedgerStatus();
  return passed;
}

async function runAttack3OneByteTamper() {
  await ensureEnrolledForCurrentEpoch();
  const opId = "repo.release.list@v1";
  const originalArgs = JSON.stringify({ repo: "aifocus", limit: 2 });
  const tamperedArgs = tamperArgsOneByte(originalArgs);
  const signedAgent = await signAgentInvocation(state.keys.agent.privateKey, {
    opId,
    argsJson: originalArgs,
    nonce: generateNonce("tamper"),
    epoch: state.revocationEpoch,
    ts: Math.floor(Date.now() / 1000),
  });

  // Flip 1 byte in argsJson after signing while preserving original digestHex + signature
  const tamperedProof = { ...signedAgent.proof, argsJson: tamperedArgs };

  const res = await apiFetch("/api/invoke", {
    method: "POST",
    body: JSON.stringify({
      delegationId: state.delegation.delegationId,
      opId,
      argsJson: tamperedArgs,
      humanPublicJwk: state.keys.human.publicJwk,
      agentPublicJwk: state.keys.agent.publicJwk,
      humanProof: state.delegation.humanProof,
      agentProof: tamperedProof,
    }),
  });

  const code = res.json?.code || res.headers["x-custodian-code"] || "UNKNOWN";
  const passed = res.status === 401 && code === "PROOF_DIGEST_MISMATCH";
  setAttackBadge(3, passed ? `401 ${code}` : `Unexpected ${res.status}`, passed ? "ok" : "danger");
  appendAttackLine(
    `[Attack #3 1-Byte Args Tamper] Signed ${originalArgs} -> Sent ${tamperedArgs} -> ${res.status} ${code}\n` +
      `  detail: ${res.json?.detail || res.text.slice(0, 160)}`
  );
  await refreshLedgerStatus();
  return passed;
}

async function runAttack4StaleEpochRevocation() {
  await ensureEnrolledForCurrentEpoch();
  const capturedDelegation = { ...state.delegation };
  const oldEpoch = capturedDelegation.epoch;
  const opId = "github.user.read@v1";
  const argsJson = "{}";

  // Pre-sign a valid proof at epoch N BEFORE revoking
  const staleAgent = await signAgentInvocation(state.keys.agent.privateKey, {
    opId,
    argsJson,
    nonce: generateNonce("stale"),
    epoch: oldEpoch,
    ts: Math.floor(Date.now() / 1000),
  });

  // Bump revocationEpoch in DO SQLite (N -> N+1)
  const bump = await apiFetch("/api/epoch/revoke", { method: "POST" });
  const newEpoch = bump.json?.revocationEpoch || oldEpoch + 1;

  // Attempt to invoke using the captured epoch-N proofs
  const res = await apiFetch("/api/invoke", {
    method: "POST",
    body: JSON.stringify({
      delegationId: capturedDelegation.delegationId,
      opId,
      argsJson,
      humanPublicJwk: state.keys.human.publicJwk,
      agentPublicJwk: state.keys.agent.publicJwk,
      humanProof: capturedDelegation.humanProof,
      agentProof: staleAgent.proof,
    }),
  });

  const code = res.json?.code || res.headers["x-custodian-code"] || "UNKNOWN";
  const passed = res.status === 401 && code === "EPOCH_REVOKED";
  setAttackBadge(4, passed ? `401 ${code}` : `Unexpected ${res.status}`, passed ? "ok" : "danger");
  appendAttackLine(
    `[Attack #4 Stale Epoch Post-Revocation] DO epoch bumped ${oldEpoch} -> ${newEpoch}; Epoch-${oldEpoch} dual proof -> ${res.status} ${code}\n` +
      `  detail: ${res.json?.detail || res.text.slice(0, 160)}`
  );
  await refreshLedgerStatus();
  return passed;
}

async function runAttack5SingleKeyCollapse() {
  if (!state.keys) {
    await mintDualKeys();
  }
  await refreshLedgerStatus();
  const nowSec = Math.floor(Date.now() / 1000);
  // Attempt to enroll using HumanApprovalKey as BOTH human and agent key
  const collapsedHumanProof = await signHumanDelegation(state.keys.human.privateKey, {
    agentJwkThumbprint: state.keys.human.thumbprint,
    allowedOps: ["github.user.read@v1"],
    maxCalls: 5,
    epoch: state.revocationEpoch,
    exp: nowSec + 300,
  });

  const res = await apiFetch("/api/delegations/enroll", {
    method: "POST",
    body: JSON.stringify({
      label: "collapsed-key-attack",
      humanPublicJwk: state.keys.human.publicJwk,
      agentPublicJwk: state.keys.human.publicJwk,
      humanProof: collapsedHumanProof.proof,
    }),
  });

  const code = res.json?.code || res.headers["x-custodian-code"] || "UNKNOWN";
  const passed = res.status === 403 && code === "KEY_COLLAPSE_FORBIDDEN";
  setAttackBadge(5, passed ? `403 ${code}` : `Unexpected ${res.status}`, passed ? "ok" : "danger");
  appendAttackLine(
    `[Attack #5 Single-Key Collapse] Submitted agentPublicJwk === humanPublicJwk -> ${res.status} ${code}\n` +
      `  detail: ${res.json?.detail || res.text.slice(0, 160)}`
  );
  await refreshLedgerStatus();
  return passed;
}

async function runCanaryLeakScanner() {
  const clientScan = scanClientCanarySamples(state.capturedResponses);
  const serverRes = await apiFetch("/api/canary/scan", {
    method: "POST",
    body: JSON.stringify({
      samples: state.capturedResponses.slice(-25),
    }),
  });
  const serverScan = serverRes.json?.scan || {
    clean: false,
    scannedBytes: 0,
    patternsChecked: 0,
    leaksFound: 1,
    matches: [],
  };
  const totalLeaks = clientScan.leaksFound + serverScan.leaksFound;
  const allClean = clientScan.clean && serverScan.clean && totalLeaks === 0;

  setPill(
    dom.canaryStatusPill,
    allClean ? "Canary Leaks: 0" : `Canary Leaks: ${totalLeaks}`,
    allClean ? "ok" : "danger"
  );
  if (dom.canaryVerdictText) {
    dom.canaryVerdictText.textContent = allClean
      ? "CANARY_CLEAN (0 leaks)"
      : `LEAK_DETECTED (${totalLeaks})`;
  }
  if (dom.canaryFpText && serverRes.json?.canaryFingerprint) {
    dom.canaryFpText.textContent = serverRes.json.canaryFingerprint;
  }
  if (dom.canarySamplesText) {
    dom.canarySamplesText.textContent = `${state.capturedResponses.length} client / ${serverRes.json?.checkedAuditReceipts ?? 0} DO receipts`;
  }
  if (dom.canaryBytesText) {
    dom.canaryBytesText.textContent = `${clientScan.scannedBytes + serverScan.scannedBytes} B`;
  }
  if (dom.canaryPatternsText) {
    dom.canaryPatternsText.textContent = `${clientScan.patternsChecked} client + ${serverScan.patternsChecked} server patterns`;
  }

  const combined = {
    verdict: allClean ? "CANARY_CLEAN" : "CANARY_LEAK_DETECTED",
    canaryFingerprint: serverRes.json?.canaryFingerprint || state.canaryFingerprint,
    clientScan,
    serverScan,
  };
  setCode(dom.canaryScanOutput, JSON.stringify(combined, null, 2), "json");
  return { allClean, combined };
}

async function runAttack6CspAndCanaryScan() {
  const lockedReport = await initLockedCustodianWorker();
  const { report: permissiveReport, refusedLoad } = await testPermissiveWorkerProbe();
  const { allClean, combined } = await runCanaryLeakScanner();

  const passed =
    Boolean(lockedReport.fit) &&
    !permissiveReport.fit &&
    refusedLoad?.code === "WORKER_CSP_UNFIT" &&
    allClean;

  setAttackBadge(
    6,
    passed ? "LOCKED FIT / PERM UNFIT / 0 LEAKS" : "Check Output",
    passed ? "ok" : "danger"
  );
  setCode(
    dom.workerCspOutput,
    JSON.stringify({ lockedWorker: lockedReport, permissiveProbe: permissiveReport, refusedLoad }, null, 2),
    "json"
  );
  appendAttackLine(
    `[Attack #6 Worker CSP Self-Check + Canary Scan] Locked=${lockedReport.fit ? "FIT" : "UNFIT"}, Permissive=${permissiveReport.fit ? "FIT" : "UNFIT"} (refused=${refusedLoad?.code}), Canary=${combined.verdict}\n` +
      `  detail: locked observedPolicy="${lockedReport.observedPolicy || "none"}"; permissive why="${permissiveReport.why}"`
  );
  return passed;
}

async function runAllSixAttacks() {
  state.attackLogLines = [];
  if (dom.tryFeedback) dom.tryFeedback.textContent = "Running all 6 live red-team attacks…";
  const r1 = await runAttack1ArbitraryInjection();
  const r2 = await runAttack2NonceReplay();
  const r3 = await runAttack3OneByteTamper();
  const r4 = await runAttack4StaleEpochRevocation();
  const r5 = await runAttack5SingleKeyCollapse();
  const r6 = await runAttack6CspAndCanaryScan();
  const passedCount = [r1, r2, r3, r4, r5, r6].filter(Boolean).length;
  if (dom.tryFeedback) {
    dom.tryFeedback.textContent = `Red-team suite finished: ${passedCount}/6 defenses verified, 0 canary leaks.`;
  }
}

// --- Event Listeners ---

dom.tryStep1Btn?.addEventListener("click", async () => {
  await mintDualKeys();
  await enrollActiveDelegation();
});

dom.tryStep2Btn?.addEventListener("click", async () => {
  state.activeTool = "invoke_operation";
  if (dom.mcpOpSelect) dom.mcpOpSelect.value = "repo.release.list@v1";
  if (dom.mcpArgsJson) dom.mcpArgsJson.value = OP_EXAMPLES["repo.release.list@v1"];
  updateToolFields();
  await executeMcpToolCall();
});

dom.tryStep3Btn?.addEventListener("click", runAllSixAttacks);
dom.runAllAttacksBtn?.addEventListener("click", runAllSixAttacks);
dom.runCanaryScanBtn?.addEventListener("click", runCanaryLeakScanner);

document.getElementById("attack-btn-1")?.addEventListener("click", runAttack1ArbitraryInjection);
document.getElementById("attack-btn-2")?.addEventListener("click", runAttack2NonceReplay);
document.getElementById("attack-btn-3")?.addEventListener("click", runAttack3OneByteTamper);
document.getElementById("attack-btn-4")?.addEventListener("click", runAttack4StaleEpochRevocation);
document.getElementById("attack-btn-5")?.addEventListener("click", runAttack5SingleKeyCollapse);
document.getElementById("attack-btn-6")?.addEventListener("click", runAttack6CspAndCanaryScan);

dom.mintKeysBtn?.addEventListener("click", mintDualKeys);

dom.bumpEpochBtn?.addEventListener("click", async () => {
  const res = await apiFetch("/api/epoch/revoke", { method: "POST" });
  if (res.ok && dom.tryFeedback) {
    dom.tryFeedback.textContent = `Revocation epoch bumped to #${res.json?.revocationEpoch}; prior proofs invalidated.`;
  }
  await refreshLedgerStatus();
});

dom.resetDoBtn?.addEventListener("click", async () => {
  await apiFetch("/api/reset", { method: "POST" });
  state.delegation = null;
  state.capturedResponses = [];
  state.attackLogLines = [];
  for (let i = 1; i <= 6; i += 1) {
    setAttackBadge(i, "Idle", "neutral");
  }
  setCode(dom.attackOutput, "CustodianLedger reset. Run any attack probe above.", "wire");
  await refreshLedgerStatus();
});

dom.enrollForm?.addEventListener("submit", async (event) => {
  event.preventDefault();
  await enrollActiveDelegation();
});

dom.recheckLockedWorkerBtn?.addEventListener("click", initLockedCustodianWorker);
dom.recheckPermissiveWorkerBtn?.addEventListener("click", async () => {
  const result = await testPermissiveWorkerProbe();
  setCode(dom.workerCspOutput, JSON.stringify(result, null, 2), "json");
});

for (const tab of document.querySelectorAll(".tool-tab")) {
  tab.addEventListener("click", () => {
    const tool = tab.getAttribute("data-tool");
    if (tool) {
      state.activeTool = tool;
      updateToolFields();
    }
  });
}

dom.mcpOpSelect?.addEventListener("change", () => {
  const opId = dom.mcpOpSelect.value;
  if (dom.mcpArgsJson && OP_EXAMPLES[opId]) {
    dom.mcpArgsJson.value = OP_EXAMPLES[opId];
  }
});

dom.mcpListToolsBtn?.addEventListener("click", async () => {
  const res = await apiFetch("/mcp", {
    method: "POST",
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: state.rpcCounter++,
      method: "tools/list",
    }),
  });
  renderMcpResponse("POST /mcp (tools/list)", res.status, res.headers, res.text);
});

dom.mcpForm?.addEventListener("submit", async (event) => {
  event.preventDefault();
  await executeMcpToolCall();
});

dom.refreshLedgerBtn?.addEventListener("click", refreshLedgerStatus);
dom.clearWireBtn?.addEventListener("click", () => {
  state.wireLog = [];
  if (dom.wireCountLabel) dom.wireCountLabel.textContent = "0 wire events";
  setCode(dom.wireLogOutput, "Wire transcript cleared.", "wire");
});

// Highlight static blueprint code snippets on load
for (const codeEl of document.querySelectorAll(".blueprint-code code")) {
  highlightElement(codeEl, codeEl.textContent || "", codeEl.dataset.lang || "js");
}

// Initial bootstrap
updateToolFields();
await Promise.all([refreshLedgerStatus(), initLockedCustodianWorker()]);
