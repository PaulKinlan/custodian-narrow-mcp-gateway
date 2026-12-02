import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { CustodianLedgerStore } from "../src/custodian-ledger.ts";
import { handleMcpJsonRpc, NARROW_MCP_TOOLS } from "../src/mcp-handler.ts";
import {
  applySecurityHeaders,
  LOCKED_WORKER_CSP,
  PAGE_CSP_HEADER,
  PERMISSIVE_WORKER_CSP,
} from "../src/headers.ts";
import {
  generateDualKeyPairs,
  generateNonce,
  signAgentInvocation,
  signHumanDelegation,
} from "../public/lib/custodian-crypto.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

function createSqliteStore() {
  let db = new DatabaseSync(":memory:");
  return new CustodianLedgerStore({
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
  });
}

describe("Narrow 4-Tool Streamable HTTP MCP Gateway", () => {
  it("exposes strictly the 4 fixed tools in tools/list", async () => {
    const store = createSqliteStore();
    const init = await handleMcpJsonRpc(
      { jsonrpc: "2.0", id: 1, method: "initialize" },
      store,
      "sess_mcp_1"
    );
    assert.equal(init.status, 200);
    assert.equal(init.headers["MCP-Protocol-Version"], "2025-03-26");

    const list = await handleMcpJsonRpc(
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      store,
      "sess_mcp_1"
    );
    assert.equal(list.status, 200);
    const names = list.body.result.tools.map((t) => t.name);
    assert.deepEqual(names, [
      "search_capabilities",
      "describe_operation",
      "connection_status",
      "invoke_operation",
    ]);
    assert.equal(NARROW_MCP_TOOLS.length, 4);
  });

  it("handles search_capabilities, describe_operation, connection_status, and invoke_operation", async () => {
    const store = createSqliteStore();
    const search = await handleMcpJsonRpc(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "search_capabilities", arguments: { query: "github" } },
      },
      store,
      "sess_mcp_2"
    );
    assert.equal(search.status, 200);
    assert.equal(search.body.result.structuredContent.count, 2);

    const desc = await handleMcpJsonRpc(
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "describe_operation",
          arguments: { opId: "inference.summary.run@v1" },
        },
      },
      store,
      "sess_mcp_2"
    );
    assert.equal(desc.status, 200);
    assert.equal(desc.body.result.structuredContent.operation.provider, "deepseek");

    const status = await handleMcpJsonRpc(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "connection_status", arguments: {} },
      },
      store,
      "sess_mcp_2"
    );
    assert.equal(status.status, 200);
    assert.equal(status.body.result.structuredContent.revocationEpoch, 1);
    assert.match(status.body.result.structuredContent.canaryFingerprint, /^sha256:[0-9a-f]{16}$/);

    // Enroll and invoke via MCP
    const keys = await generateDualKeyPairs();
    const nowSec = Math.floor(Date.now() / 1000);
    const humanSigned = await signHumanDelegation(keys.human.privateKey, {
      agentJwkThumbprint: keys.agent.thumbprint,
      allowedOps: ["repo.release.list@v1"],
      maxCalls: 3,
      epoch: 1,
      exp: nowSec + 300,
    });
    const enrolled = await store.enrollDelegation({
      humanPublicJwk: keys.human.publicJwk,
      agentPublicJwk: keys.agent.publicJwk,
      humanProof: humanSigned.proof,
      nowSec,
    });

    const argsJson = JSON.stringify({ repo: "port-authority", limit: 2 });
    const agentSigned = await signAgentInvocation(keys.agent.privateKey, {
      opId: "repo.release.list@v1",
      argsJson,
      nonce: generateNonce("mcp"),
      epoch: 1,
      ts: nowSec,
    });

    const invoked = await handleMcpJsonRpc(
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "invoke_operation",
          arguments: {
            delegationId: enrolled.delegation.delegationId,
            opId: "repo.release.list@v1",
            argsJson,
            humanPublicJwk: keys.human.publicJwk,
            agentPublicJwk: keys.agent.publicJwk,
            humanProof: humanSigned.proof,
            agentProof: agentSigned.proof,
          },
        },
      },
      store,
      "sess_mcp_2"
    );

    assert.equal(invoked.status, 200);
    assert.equal(invoked.headers["X-Custodian-Decision"], "ALLOW");
    assert.equal(invoked.headers["X-Custodian-Canary-Clean"], "true");
    assert.equal(invoked.body.result.isError, false);
    assert.equal(invoked.body.result.structuredContent.projection.repo, "PaulKinlan/port-authority");
  });

  it("rejects unknown MCP tool names with 403 TOOL_NOT_ALLOWLISTED", async () => {
    const store = createSqliteStore();
    const res = await handleMcpJsonRpc(
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "http_fetch_arbitrary", arguments: { url: "https://example.com" } },
      },
      store,
      "sess_mcp_3"
    );
    assert.equal(res.status, 403);
    assert.equal(res.headers["X-Custodian-Code"], "TOOL_NOT_ALLOWLISTED");
  });
});

describe("Security headers and Wrangler Durable Object SQLite configuration", () => {
  it("enforces strict page CSP, locked Worker CSP, and removes X-Frame-Options", () => {
    const htmlHeaders = new Headers({ "X-Frame-Options": "DENY" });
    applySecurityHeaders(htmlHeaders, { isHtml: true });
    assert.equal(htmlHeaders.get("X-Frame-Options"), null);
    assert.equal(htmlHeaders.get("X-Content-Type-Options"), "nosniff");
    assert.match(
      htmlHeaders.get("Content-Security-Policy") || "",
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/
    );
    assert.match(PAGE_CSP_HEADER, /worker-src 'self'/);

    const workerHeaders = new Headers();
    applySecurityHeaders(workerHeaders, { workerCsp: LOCKED_WORKER_CSP });
    assert.equal(
      workerHeaders.get("Content-Security-Policy"),
      "default-src 'none'; script-src 'self'; connect-src 'self'"
    );
    assert.notEqual(LOCKED_WORKER_CSP, PERMISSIVE_WORKER_CSP);
  });

  it("configures CustodianLedger SQLite DO and run_worker_first in wrangler.jsonc", () => {
    const cfg = JSON.parse(fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8"));
    assert.equal(cfg.name, "custodian-narrow-mcp-gateway");
    const bindings = cfg.durable_objects?.bindings || [];
    assert.ok(
      bindings.some((b) => b.name === "CUSTODIAN_LEDGER" && b.class_name === "CustodianLedger")
    );
    const migrations = cfg.migrations || [];
    assert.ok(
      migrations.some((m) => Array.isArray(m.new_sqlite_classes) && m.new_sqlite_classes.includes("CustodianLedger"))
    );
    const rwf = cfg.assets?.run_worker_first || [];
    for (const required of ["/", "/index.html", "/styles.css", "/app.js", "/lib/*", "/workers/*", "/mcp", "/api/*"]) {
      assert.ok(rwf.includes(required), `wrangler.jsonc run_worker_first missing ${required}`);
    }
  });
});
