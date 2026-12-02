import {
  computeCanaryFingerprint,
  computeJwkThumbprint,
  generateCanarySecret,
  isValidP256PublicJwk,
  normalizeP256PublicJwk,
  scanForCanaryLeak,
  verifyAgentProof,
  verifyHumanProof,
  type AgentProofEnvelope,
  type CanaryScanResult,
  type HumanProofEnvelope,
  type P256PublicJwk,
} from "./crypto-proofs.ts";
import {
  detectArbitraryTargetInjection,
  executeFixedUpstreamConnector,
  getFixedOperation,
  validateOperationArgs,
} from "./operations.ts";

export type SqlRowValue = string | number | null | ArrayBuffer;

export interface SqlStorageAdapter {
  sqlExec<T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
    query: string,
    ...bindings: unknown[]
  ): T[];
  deleteAll(): Promise<void>;
}

export interface DelegationSummary {
  delegationId: string;
  label: string;
  humanThumbprint: string;
  agentThumbprint: string;
  allowedOps: string[];
  maxCalls: number;
  callsUsed: number;
  epoch: number;
  exp: number;
  revoked: boolean;
  createdAt: number;
}

export interface AuditReceiptRow {
  id: number;
  ts: number;
  route: string;
  toolName: string;
  opId: string | null;
  delegationId: string | null;
  decision: "ALLOW" | "DENY";
  status: number;
  code: string;
  detail: string;
  epoch: number;
  nonce: string | null;
  digestHex: string | null;
  canaryClean: boolean;
}

export interface EnrollDelegationInput {
  label?: string;
  humanPublicJwk: unknown;
  agentPublicJwk: unknown;
  humanProof: unknown;
  nowSec?: number;
}

export interface InvokeOperationInput {
  delegationId?: string;
  opId?: string;
  argsJson?: string;
  humanPublicJwk?: unknown;
  agentPublicJwk?: unknown;
  humanProof?: unknown;
  agentProof?: unknown;
  route?: string;
  toolName?: string;
  rawEnvelope?: Record<string, unknown>;
  nowSec?: number;
}

export interface LedgerActionResult {
  ok: boolean;
  status: number;
  decision: "ALLOW" | "DENY";
  code: string;
  detail: string;
  epoch: number;
  delegationId?: string;
  opId?: string;
  callsUsed?: number;
  maxCalls?: number;
  recomputedDigestHex?: string;
  projection?: Record<string, unknown>;
  receipt?: AuditReceiptRow;
  canaryClean: boolean;
}

const MAX_AUDIT_ROWS = 40;
const MAX_CLOCK_SKEW_SEC = 300;
const MAX_DELEGATION_TTL_SEC = 3600;
const ALLOWED_INVOKE_KEYS = new Set([
  "delegationId",
  "opId",
  "argsJson",
  "humanPublicJwk",
  "agentPublicJwk",
  "humanProof",
  "agentProof",
  "sessionId",
]);

function isRecord(val: unknown): val is Record<string, unknown> {
  return Boolean(val && typeof val === "object" && !Array.isArray(val));
}

function parseHumanProof(input: unknown): HumanProofEnvelope | null {
  if (!isRecord(input)) return null;
  if (!isRecord(input.payload) || typeof input.signature !== "string") {
    return null;
  }
  const p = input.payload;
  if (
    typeof p.agentJwkThumbprint !== "string" ||
    !Array.isArray(p.allowedOps) ||
    typeof p.maxCalls !== "number" ||
    typeof p.epoch !== "number" ||
    typeof p.exp !== "number"
  ) {
    return null;
  }
  return {
    payload: {
      agentJwkThumbprint: p.agentJwkThumbprint,
      allowedOps: p.allowedOps.map((item) => String(item)),
      maxCalls: p.maxCalls,
      epoch: p.epoch,
      exp: p.exp,
    },
    signature: input.signature,
  };
}

function parseAgentProof(input: unknown): AgentProofEnvelope | null {
  if (!isRecord(input)) return null;
  if (
    typeof input.opId !== "string" ||
    typeof input.argsJson !== "string" ||
    typeof input.nonce !== "string" ||
    typeof input.epoch !== "number" ||
    typeof input.ts !== "number" ||
    typeof input.digestHex !== "string" ||
    typeof input.signature !== "string"
  ) {
    return null;
  }
  return {
    opId: input.opId,
    argsJson: input.argsJson,
    nonce: input.nonce,
    epoch: input.epoch,
    ts: input.ts,
    digestHex: input.digestHex,
    signature: input.signature,
  };
}

export class CustodianLedgerStore {
  private readonly storage: SqlStorageAdapter;
  private initialized = false;

  constructor(storage: SqlStorageAdapter) {
    this.storage = storage;
  }

  private ensureSchema(): void {
    if (this.initialized) return;

    this.storage.sqlExec(`
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS delegations (
        delegation_id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        human_jwk_json TEXT NOT NULL,
        human_thumbprint TEXT NOT NULL,
        agent_jwk_json TEXT NOT NULL,
        agent_thumbprint TEXT NOT NULL,
        allowed_ops_json TEXT NOT NULL,
        max_calls INTEGER NOT NULL,
        calls_used INTEGER NOT NULL DEFAULT 0,
        epoch INTEGER NOT NULL,
        exp INTEGER NOT NULL,
        human_proof_sig TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS consumed_nonces (
        nonce TEXT PRIMARY KEY,
        delegation_id TEXT NOT NULL,
        op_id TEXT NOT NULL,
        consumed_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        route TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        op_id TEXT,
        delegation_id TEXT,
        decision TEXT NOT NULL,
        status INTEGER NOT NULL,
        code TEXT NOT NULL,
        detail TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        nonce TEXT,
        digest_hex TEXT,
        canary_clean INTEGER NOT NULL
      );
    `);

    const epochRows = this.storage.sqlExec<{ value: string }>(
      "SELECT value FROM meta WHERE key = ?",
      "revocation_epoch"
    );
    if (epochRows.length === 0) {
      this.storage.sqlExec(
        "INSERT INTO meta (key, value) VALUES (?, ?)",
        "revocation_epoch",
        "1"
      );
    }

    const canaryRows = this.storage.sqlExec<{ value: string }>(
      "SELECT value FROM meta WHERE key = ?",
      "upstream_canary_token"
    );
    if (canaryRows.length === 0) {
      this.storage.sqlExec(
        "INSERT INTO meta (key, value) VALUES (?, ?)",
        "upstream_canary_token",
        generateCanarySecret()
      );
    }

    const connRows = this.storage.sqlExec<{ value: string }>(
      "SELECT value FROM meta WHERE key = ?",
      "upstream_connected"
    );
    if (connRows.length === 0) {
      this.storage.sqlExec(
        "INSERT INTO meta (key, value) VALUES (?, ?)",
        "upstream_connected",
        "1"
      );
    }

    this.initialized = true;
  }

  public getRevocationEpoch(): number {
    this.ensureSchema();
    const rows = this.storage.sqlExec<{ value: string }>(
      "SELECT value FROM meta WHERE key = ?",
      "revocation_epoch"
    );
    return Number(rows[0]?.value ?? "1");
  }

  private getUpstreamCanarySecret(): string {
    this.ensureSchema();
    const rows = this.storage.sqlExec<{ value: string }>(
      "SELECT value FROM meta WHERE key = ?",
      "upstream_canary_token"
    );
    const val = rows[0]?.value;
    if (!val) {
      const fresh = generateCanarySecret();
      this.storage.sqlExec(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
        "upstream_canary_token",
        fresh
      );
      return fresh;
    }
    return val;
  }

  private appendAudit(entry: {
    ts: number;
    route: string;
    toolName: string;
    opId: string | null;
    delegationId: string | null;
    decision: "ALLOW" | "DENY";
    status: number;
    code: string;
    detail: string;
    epoch: number;
    nonce: string | null;
    digestHex: string | null;
  }): AuditReceiptRow {
    const canary = this.getUpstreamCanarySecret();
    const safeDetail = entry.detail.slice(0, 280);
    const scan = scanForCanaryLeak(
      [
        { location: "audit.detail", text: safeDetail },
        { location: "audit.code", text: entry.code },
        { location: "audit.opId", text: entry.opId ?? "" },
      ],
      canary
    );
    const sanitizedDetail = scan.clean
      ? safeDetail
      : "Redacted: response failed canary hygiene gate.";

    this.storage.sqlExec(
      `INSERT INTO audit_log
        (ts, route, tool_name, op_id, delegation_id, decision, status, code, detail, epoch, nonce, digest_hex, canary_clean)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      entry.ts,
      entry.route.slice(0, 64),
      entry.toolName.slice(0, 64),
      entry.opId ? entry.opId.slice(0, 64) : null,
      entry.delegationId ? entry.delegationId.slice(0, 64) : null,
      entry.decision,
      entry.status,
      entry.code.slice(0, 64),
      sanitizedDetail,
      entry.epoch,
      entry.nonce ? entry.nonce.slice(0, 80) : null,
      entry.digestHex ? entry.digestHex.slice(0, 64) : null,
      scan.clean ? 1 : 0
    );

    const inserted = this.storage.sqlExec<{
      id: number;
      ts: number;
      route: string;
      tool_name: string;
      op_id: string | null;
      delegation_id: string | null;
      decision: string;
      status: number;
      code: string;
      detail: string;
      epoch: number;
      nonce: string | null;
      digest_hex: string | null;
      canary_clean: number;
    }>("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1");

    const row = inserted[0];
    return {
      id: Number(row.id),
      ts: Number(row.ts),
      route: String(row.route),
      toolName: String(row.tool_name),
      opId: row.op_id ? String(row.op_id) : null,
      delegationId: row.delegation_id ? String(row.delegation_id) : null,
      decision: row.decision === "ALLOW" ? "ALLOW" : "DENY",
      status: Number(row.status),
      code: String(row.code),
      detail: String(row.detail),
      epoch: Number(row.epoch),
      nonce: row.nonce ? String(row.nonce) : null,
      digestHex: row.digest_hex ? String(row.digest_hex) : null,
      canaryClean: Number(row.canary_clean) === 1,
    };
  }

  public listDelegations(): DelegationSummary[] {
    this.ensureSchema();
    const rows = this.storage.sqlExec<{
      delegation_id: string;
      label: string;
      human_thumbprint: string;
      agent_thumbprint: string;
      allowed_ops_json: string;
      max_calls: number;
      calls_used: number;
      epoch: number;
      exp: number;
      revoked: number;
      created_at: number;
    }>("SELECT * FROM delegations ORDER BY created_at DESC LIMIT 25");

    return rows.map((r) => ({
      delegationId: String(r.delegation_id),
      label: String(r.label),
      humanThumbprint: String(r.human_thumbprint),
      agentThumbprint: String(r.agent_thumbprint),
      allowedOps: JSON.parse(String(r.allowed_ops_json)) as string[],
      maxCalls: Number(r.max_calls),
      callsUsed: Number(r.calls_used),
      epoch: Number(r.epoch),
      exp: Number(r.exp),
      revoked: Number(r.revoked) === 1,
      createdAt: Number(r.created_at),
    }));
  }

  public listAuditReceipts(limit = MAX_AUDIT_ROWS): AuditReceiptRow[] {
    this.ensureSchema();
    const bounded = Math.max(1, Math.min(100, Math.floor(limit)));
    const rows = this.storage.sqlExec<{
      id: number;
      ts: number;
      route: string;
      tool_name: string;
      op_id: string | null;
      delegation_id: string | null;
      decision: string;
      status: number;
      code: string;
      detail: string;
      epoch: number;
      nonce: string | null;
      digest_hex: string | null;
      canary_clean: number;
    }>("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", bounded);

    return rows.map((row) => ({
      id: Number(row.id),
      ts: Number(row.ts),
      route: String(row.route),
      toolName: String(row.tool_name),
      opId: row.op_id ? String(row.op_id) : null,
      delegationId: row.delegation_id ? String(row.delegation_id) : null,
      decision: row.decision === "ALLOW" ? "ALLOW" : "DENY",
      status: Number(row.status),
      code: String(row.code),
      detail: String(row.detail),
      epoch: Number(row.epoch),
      nonce: row.nonce ? String(row.nonce) : null,
      digestHex: row.digest_hex ? String(row.digest_hex) : null,
      canaryClean: Number(row.canary_clean) === 1,
    }));
  }

  public async getStatus(): Promise<{
    ok: true;
    revocationEpoch: number;
    upstreamConnected: boolean;
    canaryFingerprint: string;
    canaryStoredInDoSqlite: boolean;
    delegationCount: number;
    activeDelegations: number;
    consumedNonceCount: number;
    auditCount: number;
    delegations: DelegationSummary[];
    recentAudit: AuditReceiptRow[];
  }> {
    this.ensureSchema();
    const epoch = this.getRevocationEpoch();
    const canary = this.getUpstreamCanarySecret();
    const canaryFingerprint = await computeCanaryFingerprint(canary);
    const connRows = this.storage.sqlExec<{ value: string }>(
      "SELECT value FROM meta WHERE key = ?",
      "upstream_connected"
    );
    const nonceRows = this.storage.sqlExec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM consumed_nonces"
    );
    const auditRows = this.storage.sqlExec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM audit_log"
    );
    const delegations = this.listDelegations();
    const nowSec = Math.floor(Date.now() / 1000);
    const activeDelegations = delegations.filter(
      (d) => !d.revoked && d.epoch === epoch && d.exp > nowSec && d.callsUsed < d.maxCalls
    ).length;

    return {
      ok: true,
      revocationEpoch: epoch,
      upstreamConnected: connRows[0]?.value === "1",
      canaryFingerprint,
      canaryStoredInDoSqlite: canary.startsWith("cst_canary_"),
      delegationCount: delegations.length,
      activeDelegations,
      consumedNonceCount: Number(nonceRows[0]?.count ?? 0),
      auditCount: Number(auditRows[0]?.count ?? 0),
      delegations,
      recentAudit: this.listAuditReceipts(25),
    };
  }

  public async enrollDelegation(
    input: EnrollDelegationInput
  ): Promise<{
    ok: boolean;
    status: number;
    code: string;
    detail: string;
    epoch: number;
    delegation?: DelegationSummary;
    receipt: AuditReceiptRow;
  }> {
    this.ensureSchema();
    const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
    const currentEpoch = this.getRevocationEpoch();

    const fail = (status: number, code: string, detail: string) => {
      const receipt = this.appendAudit({
        ts: nowSec,
        route: "/api/delegations/enroll",
        toolName: "enroll_delegation",
        opId: null,
        delegationId: null,
        decision: "DENY",
        status,
        code,
        detail,
        epoch: currentEpoch,
        nonce: null,
        digestHex: null,
      });
      return { ok: false, status, code, detail, epoch: currentEpoch, receipt };
    };

    if (!isValidP256PublicJwk(input.humanPublicJwk)) {
      return fail(
        400,
        "INVALID_HUMAN_KEY",
        "humanPublicJwk must be a valid public ECDSA P-256 JWK without private 'd' material."
      );
    }
    if (!isValidP256PublicJwk(input.agentPublicJwk)) {
      return fail(
        400,
        "INVALID_AGENT_KEY",
        "agentPublicJwk must be a valid public ECDSA P-256 JWK without private 'd' material."
      );
    }

    const humanJwk: P256PublicJwk = normalizeP256PublicJwk(input.humanPublicJwk);
    const agentJwk: P256PublicJwk = normalizeP256PublicJwk(input.agentPublicJwk);
    const humanThumbprint = await computeJwkThumbprint(humanJwk);
    const agentThumbprint = await computeJwkThumbprint(agentJwk);

    // Attack #5: Single-Key Collapse rejection
    if (
      humanThumbprint === agentThumbprint ||
      (humanJwk.x === agentJwk.x && humanJwk.y === agentJwk.y)
    ) {
      return fail(
        403,
        "KEY_COLLAPSE_FORBIDDEN",
        "HumanApprovalKey and AgentSessionKey must be distinct P-256 keypairs; single-key collapse is forbidden."
      );
    }

    const proof = parseHumanProof(input.humanProof);
    if (!proof) {
      return fail(
        400,
        "MALFORMED_HUMAN_PROOF",
        "humanProof must include payload { agentJwkThumbprint, allowedOps, maxCalls, epoch, exp } and ECDSA signature."
      );
    }

    const verified = await verifyHumanProof(humanJwk, proof);
    if (!verified.valid) {
      return fail(
        401,
        "HUMAN_PROOF_INVALID",
        "humanProof ECDSA P-256 signature failed verification over canonical delegation payload."
      );
    }

    const p = verified.normalized;
    if (p.agentJwkThumbprint !== agentThumbprint) {
      return fail(
        401,
        "AGENT_THUMBPRINT_MISMATCH",
        "humanProof.payload.agentJwkThumbprint does not match the recomputed RFC 7638 thumbprint of agentPublicJwk."
      );
    }

    if (p.epoch !== currentEpoch) {
      return fail(
        401,
        "EPOCH_REVOKED",
        `humanProof epoch (${p.epoch}) does not match active Custodian revocationEpoch (${currentEpoch}).`
      );
    }

    if (p.exp <= nowSec || p.exp > nowSec + MAX_DELEGATION_TTL_SEC) {
      return fail(
        400,
        "INVALID_DELEGATION_EXPIRY",
        `Delegation expiry must be in the future and at most ${MAX_DELEGATION_TTL_SEC}s from now.`
      );
    }

    if (!Number.isInteger(p.maxCalls) || p.maxCalls < 1 || p.maxCalls > 50) {
      return fail(
        400,
        "INVALID_MAX_CALLS",
        "Delegation maxCalls must be an integer between 1 and 50."
      );
    }

    if (p.allowedOps.length === 0) {
      return fail(
        400,
        "EMPTY_ALLOWED_OPS",
        "Delegation must include at least one allowlisted operation ID."
      );
    }

    for (const opId of p.allowedOps) {
      if (!getFixedOperation(opId)) {
        return fail(
          403,
          "OPERATION_NOT_ALLOWLISTED",
          `Operation '${opId}' is not in the fixed Custodian catalog.`
        );
      }
    }

    const delegationId = `dlg_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const label =
      typeof input.label === "string" && input.label.trim().length > 0
        ? input.label.trim().slice(0, 48)
        : `agent-${agentThumbprint.slice(0, 8)}`;

    this.storage.sqlExec(
      `INSERT INTO delegations (
        delegation_id, label, human_jwk_json, human_thumbprint,
        agent_jwk_json, agent_thumbprint, allowed_ops_json,
        max_calls, calls_used, epoch, exp, human_proof_sig, revoked, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 0, ?)`,
      delegationId,
      label,
      JSON.stringify(humanJwk),
      humanThumbprint,
      JSON.stringify(agentJwk),
      agentThumbprint,
      JSON.stringify(p.allowedOps),
      p.maxCalls,
      p.epoch,
      p.exp,
      proof.signature,
      nowSec
    );

    const delegation: DelegationSummary = {
      delegationId,
      label,
      humanThumbprint,
      agentThumbprint,
      allowedOps: p.allowedOps,
      maxCalls: p.maxCalls,
      callsUsed: 0,
      epoch: p.epoch,
      exp: p.exp,
      revoked: false,
      createdAt: nowSec,
    };

    const receipt = this.appendAudit({
      ts: nowSec,
      route: "/api/delegations/enroll",
      toolName: "enroll_delegation",
      opId: p.allowedOps.join(","),
      delegationId,
      decision: "ALLOW",
      status: 201,
      code: "DELEGATION_ENROLLED",
      detail: `Enrolled dual-key delegation ${delegationId} at epoch ${currentEpoch} for [${p.allowedOps.join(", ")}].`,
      epoch: currentEpoch,
      nonce: null,
      digestHex: null,
    });

    return {
      ok: true,
      status: 201,
      code: "DELEGATION_ENROLLED",
      detail: receipt.detail,
      epoch: currentEpoch,
      delegation,
      receipt,
    };
  }

  public async invokeOperation(
    input: InvokeOperationInput
  ): Promise<LedgerActionResult> {
    this.ensureSchema();
    const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
    const currentEpoch = this.getRevocationEpoch();
    const route = input.route || "/api/invoke";
    const toolName = input.toolName || "invoke_operation";
    const opId = typeof input.opId === "string" ? input.opId.trim() : "";
    const delegationId =
      typeof input.delegationId === "string" ? input.delegationId.trim() : "";

    const deny = (
      status: number,
      code: string,
      detail: string,
      extra: { nonce?: string | null; digestHex?: string | null } = {}
    ): LedgerActionResult => {
      const receipt = this.appendAudit({
        ts: nowSec,
        route,
        toolName,
        opId: opId || null,
        delegationId: delegationId || null,
        decision: "DENY",
        status,
        code,
        detail,
        epoch: currentEpoch,
        nonce: extra.nonce ?? null,
        digestHex: extra.digestHex ?? null,
      });
      return {
        ok: false,
        status,
        decision: "DENY",
        code,
        detail: receipt.detail,
        epoch: currentEpoch,
        delegationId: delegationId || undefined,
        opId: opId || undefined,
        recomputedDigestHex: extra.digestHex ?? undefined,
        receipt,
        canaryClean: receipt.canaryClean,
      };
    };

    // 1. Guard against arbitrary URL / header / method injection at envelope level (Attack #1)
    if (input.rawEnvelope) {
      for (const key of Object.keys(input.rawEnvelope)) {
        if (!ALLOWED_INVOKE_KEYS.has(key)) {
          const injection = detectArbitraryTargetInjection(
            { [key]: input.rawEnvelope[key] },
            "request"
          );
          if (injection) {
            return deny(
              403,
              "ARBITRARY_TARGET_FORBIDDEN",
              `${injection}. Narrow gateway rejects arbitrary URLs, methods, and headers.`
            );
          }
          return deny(
            403,
            "ARBITRARY_TARGET_FORBIDDEN",
            `Unexpected top-level parameter '${key}' rejected by narrow gateway.`
          );
        }
      }
    }

    // Also inspect raw argsJson early if it contains forbidden target/header coercion keys
    if (typeof input.argsJson === "string") {
      try {
        const previewArgs = JSON.parse(input.argsJson);
        const argsInjection = detectArbitraryTargetInjection(previewArgs, "args");
        if (argsInjection) {
          return deny(
            403,
            "ARBITRARY_TARGET_FORBIDDEN",
            `${argsInjection}. Custodian connectors are fixed and never accept caller URLs or Authorization headers.`
          );
        }
      } catch {
        // Malformed JSON will be rejected after proof validation or below
      }
    }

    // 2. Validate operation ID against fixed allowlist
    if (!opId || !getFixedOperation(opId)) {
      return deny(
        403,
        "OPERATION_NOT_ALLOWLISTED",
        `Operation '${opId || "(empty)"}' is not in the fixed Custodian catalog.`
      );
    }

    // 3. Validate dual public JWKs & block single-key collapse (Attack #5)
    if (!isValidP256PublicJwk(input.humanPublicJwk) || !isValidP256PublicJwk(input.agentPublicJwk)) {
      return deny(
        400,
        "INVALID_KEY_MATERIAL",
        "invoke_operation requires valid public P-256 humanPublicJwk and agentPublicJwk."
      );
    }
    const humanJwk = normalizeP256PublicJwk(input.humanPublicJwk);
    const agentJwk = normalizeP256PublicJwk(input.agentPublicJwk);
    const humanThumbprint = await computeJwkThumbprint(humanJwk);
    const agentThumbprint = await computeJwkThumbprint(agentJwk);

    if (
      humanThumbprint === agentThumbprint ||
      (humanJwk.x === agentJwk.x && humanJwk.y === agentJwk.y)
    ) {
      return deny(
        403,
        "KEY_COLLAPSE_FORBIDDEN",
        "agentPublicJwk matches humanPublicJwk; single-key collapse is forbidden."
      );
    }

    // 4. Parse both proof envelopes
    const humanProof = parseHumanProof(input.humanProof);
    if (!humanProof) {
      return deny(
        400,
        "MALFORMED_HUMAN_PROOF",
        "Missing or malformed humanProof envelope."
      );
    }
    const agentProof = parseAgentProof(input.agentProof);
    if (!agentProof) {
      return deny(
        400,
        "MALFORMED_AGENT_PROOF",
        "Missing or malformed agentProof envelope."
      );
    }

    // 5. Verify humanProof signature & binding to agentThumbprint
    const humanCheck = await verifyHumanProof(humanJwk, humanProof);
    if (!humanCheck.valid) {
      return deny(
        401,
        "HUMAN_PROOF_INVALID",
        "humanProof ECDSA P-256 signature failed verification."
      );
    }
    if (humanCheck.normalized.agentJwkThumbprint !== agentThumbprint) {
      return deny(
        401,
        "AGENT_THUMBPRINT_MISMATCH",
        "humanProof agentJwkThumbprint does not match presented agentPublicJwk."
      );
    }

    // 6. Lookup registered delegation in DO SQLite
    const delegationRows = this.storage.sqlExec<{
      delegation_id: string;
      human_thumbprint: string;
      agent_thumbprint: string;
      allowed_ops_json: string;
      max_calls: number;
      calls_used: number;
      epoch: number;
      exp: number;
      revoked: number;
    }>(
      "SELECT * FROM delegations WHERE delegation_id = ? LIMIT 1",
      delegationId
    );
    if (delegationRows.length === 0) {
      return deny(
        401,
        "DELEGATION_NOT_FOUND",
        `Delegation '${delegationId || "(empty)"}' is not enrolled in CustodianLedger.`
      );
    }
    const record = delegationRows[0];
    if (
      record.human_thumbprint !== humanThumbprint ||
      record.agent_thumbprint !== agentThumbprint
    ) {
      return deny(
        401,
        "DELEGATION_KEY_MISMATCH",
        "Presented public keys do not match the enrolled delegation key thumbprints."
      );
    }
    if (Number(record.revoked) === 1) {
      return deny(
        401,
        "DELEGATION_REVOKED",
        `Delegation '${delegationId}' has been explicitly revoked.`
      );
    }

    // 7. Check active revocationEpoch (Attack #4)
    if (
      humanCheck.normalized.epoch !== currentEpoch ||
      agentProof.epoch !== currentEpoch ||
      Number(record.epoch) !== currentEpoch
    ) {
      return deny(
        401,
        "EPOCH_REVOKED",
        `Proof epoch (human=${humanCheck.normalized.epoch}, agent=${agentProof.epoch}, record=${record.epoch}) is stale; active revocationEpoch is ${currentEpoch}.`,
        { nonce: agentProof.nonce }
      );
    }

    // 8. Check expiration, operation scope, and call budget
    if (humanCheck.normalized.exp <= nowSec || Number(record.exp) <= nowSec) {
      return deny(
        401,
        "DELEGATION_EXPIRED",
        `Delegation '${delegationId}' expired at ${record.exp}.`,
        { nonce: agentProof.nonce }
      );
    }

    const storedOps = JSON.parse(String(record.allowed_ops_json)) as string[];
    if (
      !humanCheck.normalized.allowedOps.includes(opId) ||
      !storedOps.includes(opId)
    ) {
      return deny(
        403,
        "OPERATION_NOT_DELEGATED",
        `Operation '${opId}' is outside the human-signed allowedOps [${storedOps.join(", ")}].`,
        { nonce: agentProof.nonce }
      );
    }

    if (Number(record.calls_used) >= Number(record.max_calls)) {
      return deny(
        429,
        "CALL_BUDGET_EXHAUSTED",
        `Delegation '${delegationId}' exhausted its maxCalls budget (${record.calls_used}/${record.max_calls}).`,
        { nonce: agentProof.nonce }
      );
    }

    // 9. Verify agentProof bindings against received opId and raw argsJson (Attack #3: 1-byte tamper)
    const receivedArgsJson = typeof input.argsJson === "string" ? input.argsJson : "";
    if (agentProof.opId !== opId) {
      return deny(
        401,
        "PROOF_DIGEST_MISMATCH",
        `agentProof.opId ('${agentProof.opId}') does not match requested opId ('${opId}').`,
        { nonce: agentProof.nonce }
      );
    }
    if (agentProof.argsJson !== receivedArgsJson) {
      return deny(
        401,
        "PROOF_DIGEST_MISMATCH",
        "Received argsJson bytes differ from agentProof.argsJson; byte-bound proof rejected.",
        { nonce: agentProof.nonce }
      );
    }

    const agentCheck = await verifyAgentProof(agentJwk, {
      ...agentProof,
      opId,
      argsJson: receivedArgsJson,
    });
    if (!agentCheck.digestMatches || !agentCheck.signatureValid) {
      const reason = !agentCheck.digestMatches
        ? `Canonical SHA-256 digest mismatch: received ${agentProof.digestHex.slice(0, 16)}..., recomputed ${agentCheck.recomputedDigestHex.slice(0, 16)}... over received argsJson bytes.`
        : "agentProof ECDSA P-256 signature failed verification over recomputed canonical payload bytes.";
      return deny(401, "PROOF_DIGEST_MISMATCH", reason, {
        nonce: agentProof.nonce,
        digestHex: agentCheck.recomputedDigestHex,
      });
    }

    // 10. Validate nonce format & timestamp skew
    if (!/^[A-Za-z0-9._-]{12,80}$/.test(agentProof.nonce)) {
      return deny(
        400,
        "INVALID_NONCE",
        "agentProof.nonce must be 12..80 URL-safe characters.",
        { digestHex: agentCheck.recomputedDigestHex }
      );
    }

    if (Math.abs(nowSec - agentProof.ts) > MAX_CLOCK_SKEW_SEC) {
      return deny(
        401,
        "TIMESTAMP_SKEW",
        `agentProof.ts (${agentProof.ts}) outside +- ${MAX_CLOCK_SKEW_SEC}s window.`,
        { nonce: agentProof.nonce, digestHex: agentCheck.recomputedDigestHex }
      );
    }

    // 11. Atomic single-use anti-replay check in DO SQLite (Attack #2)
    const existingNonce = this.storage.sqlExec<{ nonce: string }>(
      "SELECT nonce FROM consumed_nonces WHERE nonce = ? LIMIT 1",
      agentProof.nonce
    );
    if (existingNonce.length > 0) {
      return deny(
        409,
        "NONCE_REPLAYED",
        `Nonce '${agentProof.nonce}' was already consumed in CustodianLedger SQLite; replay rejected.`,
        { nonce: agentProof.nonce, digestHex: agentCheck.recomputedDigestHex }
      );
    }

    // 12. Parse argsJson exactly once and validate against fixed schema
    let parsedArgs: unknown;
    try {
      parsedArgs = JSON.parse(receivedArgsJson);
    } catch {
      return deny(
        400,
        "INVALID_OPERATION_ARGS",
        "Signed argsJson is not valid JSON.",
        { nonce: agentProof.nonce, digestHex: agentCheck.recomputedDigestHex }
      );
    }

    const argsCheck = validateOperationArgs(opId, parsedArgs);
    if (!argsCheck.ok) {
      return deny(argsCheck.status, argsCheck.code, argsCheck.detail, {
        nonce: agentProof.nonce,
        digestHex: agentCheck.recomputedDigestHex,
      });
    }

    // 13. Consume nonce atomically & increment calls_used BEFORE upstream dispatch
    this.storage.sqlExec(
      "INSERT INTO consumed_nonces (nonce, delegation_id, op_id, consumed_at) VALUES (?, ?, ?, ?)",
      agentProof.nonce,
      delegationId,
      opId,
      nowSec
    );
    this.storage.sqlExec(
      "UPDATE delegations SET calls_used = calls_used + 1 WHERE delegation_id = ?",
      delegationId
    );
    const updatedCallsUsed = Number(record.calls_used) + 1;

    // 14. Inject Custodian-held UPSTREAM_CANARY_TOKEN strictly inside DO connector boundary
    const canarySecret = this.getUpstreamCanarySecret();
    const canaryFingerprint = await computeCanaryFingerprint(canarySecret);
    const projection = executeFixedUpstreamConnector(
      opId,
      argsCheck.sanitized,
      canarySecret,
      canaryFingerprint
    );

    // 15. Verify zero canary leakage before returning
    const serializedProjection = JSON.stringify(projection);
    const leakScan = scanForCanaryLeak(
      [{ location: "invoke.projection", text: serializedProjection }],
      canarySecret
    );
    if (!leakScan.clean) {
      return deny(
        500,
        "CANARY_LEAK_BLOCKED",
        "Custodian egress filter blocked a response containing secret material.",
        { nonce: agentProof.nonce, digestHex: agentCheck.recomputedDigestHex }
      );
    }

    const receipt = this.appendAudit({
      ts: nowSec,
      route,
      toolName,
      opId,
      delegationId,
      decision: "ALLOW",
      status: 200,
      code: "OPERATION_INVOKED",
      detail: `Verified dual P-256 proofs (epoch ${currentEpoch}, call ${updatedCallsUsed}/${record.max_calls}) and executed fixed connector ${opId}.`,
      epoch: currentEpoch,
      nonce: agentProof.nonce,
      digestHex: agentCheck.recomputedDigestHex,
    });

    return {
      ok: true,
      status: 200,
      decision: "ALLOW",
      code: "OPERATION_INVOKED",
      detail: receipt.detail,
      epoch: currentEpoch,
      delegationId,
      opId,
      callsUsed: updatedCallsUsed,
      maxCalls: Number(record.max_calls),
      recomputedDigestHex: agentCheck.recomputedDigestHex,
      projection,
      receipt,
      canaryClean: true,
    };
  }

  public bumpRevocationEpoch(nowSec = Math.floor(Date.now() / 1000)): {
    ok: true;
    previousEpoch: number;
    revocationEpoch: number;
    receipt: AuditReceiptRow;
  } {
    this.ensureSchema();
    const previousEpoch = this.getRevocationEpoch();
    const nextEpoch = previousEpoch + 1;
    this.storage.sqlExec(
      "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
      "revocation_epoch",
      String(nextEpoch)
    );
    const receipt = this.appendAudit({
      ts: nowSec,
      route: "/api/epoch/revoke",
      toolName: "bump_revocation_epoch",
      opId: null,
      delegationId: null,
      decision: "ALLOW",
      status: 200,
      code: "EPOCH_BUMPED",
      detail: `Incremented revocationEpoch from ${previousEpoch} to ${nextEpoch}; all epoch-${previousEpoch} proofs are now rejected.`,
      epoch: nextEpoch,
      nonce: null,
      digestHex: null,
    });
    return {
      ok: true,
      previousEpoch,
      revocationEpoch: nextEpoch,
      receipt,
    };
  }

  public async scanCanaryAcrossResponses(
    extraSamples: Array<{ location: string; text: string }> = []
  ): Promise<{
    ok: true;
    canaryFingerprint: string;
    scan: CanaryScanResult;
    checkedAuditReceipts: number;
    checkedExtraSamples: number;
  }> {
    this.ensureSchema();
    const canary = this.getUpstreamCanarySecret();
    const canaryFingerprint = await computeCanaryFingerprint(canary);
    const statusSnapshot = await this.getStatus();
    const samples: Array<{ location: string; text: string }> = [
      { location: "do.status", text: JSON.stringify(statusSnapshot) },
      ...statusSnapshot.recentAudit.map((row) => ({
        location: `audit#${row.id}`,
        text: JSON.stringify(row),
      })),
      ...extraSamples.slice(0, 40).map((s, idx) => ({
        location: String(s.location || `client-sample-${idx}`).slice(0, 64),
        text: String(s.text ?? "").slice(0, 16384),
      })),
    ];

    const scan = scanForCanaryLeak(samples, canary);
    return {
      ok: true,
      canaryFingerprint,
      scan,
      checkedAuditReceipts: statusSnapshot.recentAudit.length,
      checkedExtraSamples: Math.min(extraSamples.length, 40),
    };
  }

  public async resetAll(): Promise<{
    ok: true;
    revocationEpoch: number;
    canaryFingerprint: string;
  }> {
    await this.storage.deleteAll();
    this.initialized = false;
    this.ensureSchema();
    const canary = this.getUpstreamCanarySecret();
    return {
      ok: true,
      revocationEpoch: this.getRevocationEpoch(),
      canaryFingerprint: await computeCanaryFingerprint(canary),
    };
  }
}
