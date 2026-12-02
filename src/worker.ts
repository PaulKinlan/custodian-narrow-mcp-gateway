import { DurableObject } from "cloudflare:workers";
import {
  CustodianLedgerStore,
  type SqlRowValue,
  type SqlStorageAdapter,
} from "./custodian-ledger.ts";
import {
  applySecurityHeaders,
  jsonResponse,
  LOCKED_WORKER_CSP,
  PERMISSIVE_WORKER_CSP,
} from "./headers.ts";
import { handleMcpJsonRpc, MCP_PROTOCOL_VERSION, NARROW_MCP_TOOLS } from "./mcp-handler.ts";
import { FIXED_OPERATIONS, getFixedOperation, searchFixedOperations } from "./operations.ts";

const MAX_REQUEST_BYTES = 32768;
const DEFAULT_SESSION_ID = "custodian-default";

function resolveSessionId(request: Request, url: URL): string {
  const fromHeader = request.headers.get("X-Custodian-Session") || request.headers.get("Mcp-Session-Id");
  const fromQuery = url.searchParams.get("session");
  const candidate = (fromHeader || fromQuery || DEFAULT_SESSION_ID).trim();
  if (/^[A-Za-z0-9_-]{4,48}$/.test(candidate)) {
    return candidate;
  }
  return DEFAULT_SESSION_ID;
}

async function readJsonBody(request: Request): Promise<{ ok: true; data: unknown } | { ok: false; response: Response }> {
  const contentLength = request.headers.get("Content-Length");
  if (contentLength) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > MAX_REQUEST_BYTES) {
      return {
        ok: false,
        response: jsonResponse(
          { ok: false, code: "PAYLOAD_TOO_LARGE", error: `Request exceeds ${MAX_REQUEST_BYTES} bytes.` },
          413
        ),
      };
    }
  }
  const raw = new Uint8Array(await request.arrayBuffer());
  if (raw.byteLength > MAX_REQUEST_BYTES) {
    return {
      ok: false,
      response: jsonResponse(
        { ok: false, code: "PAYLOAD_TOO_LARGE", error: `Request exceeds ${MAX_REQUEST_BYTES} bytes.` },
        413
      ),
    };
  }
  if (raw.byteLength === 0) {
    return { ok: true, data: {} };
  }
  try {
    return { ok: true, data: JSON.parse(new TextDecoder().decode(raw)) };
  } catch {
    return {
      ok: false,
      response: jsonResponse(
        { ok: false, code: "INVALID_JSON", error: "Request body must be valid JSON." },
        400
      ),
    };
  }
}

export class CustodianLedger extends DurableObject<Env> {
  private readonly store: CustodianLedgerStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const adapter: SqlStorageAdapter = {
      sqlExec: <T extends Record<string, SqlRowValue> = Record<string, SqlRowValue>>(
        query: string,
        ...bindings: unknown[]
      ): T[] => {
        const cursor = ctx.storage.sql.exec<T>(query, ...bindings);
        return cursor.toArray();
      },
      deleteAll: async () => {
        await ctx.storage.deleteAll();
      },
    };
    this.store = new CustodianLedgerStore(adapter);
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;
    const sessionId = resolveSessionId(request, url);

    if (pathname === "/mcp") {
      if (request.method === "GET") {
        return jsonResponse(
          {
            ok: true,
            protocolVersion: MCP_PROTOCOL_VERSION,
            transport: "streamable-http",
            tools: NARROW_MCP_TOOLS.map((t) => t.name),
            hint: "Send JSON-RPC 2.0 requests via POST /mcp",
          },
          200,
          {
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            "Mcp-Session-Id": sessionId,
          }
        );
      }
      if (request.method === "DELETE") {
        return jsonResponse({ ok: true, closed: true, sessionId }, 200, {
          "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
          "Mcp-Session-Id": sessionId,
        });
      }
      if (request.method !== "POST") {
        return jsonResponse(
          { ok: false, error: "Method not allowed on /mcp" },
          405,
          { Allow: "GET, POST, DELETE" }
        );
      }
      const parsed = await readJsonBody(request);
      if (!parsed.ok) return parsed.response;
      const rpc = await handleMcpJsonRpc(parsed.data, this.store, sessionId);
      if (rpc.body === null) {
        const headers = new Headers(rpc.headers);
        headers.set("Cache-Control", "no-store");
        applySecurityHeaders(headers);
        return new Response(null, { status: rpc.status, headers });
      }
      return jsonResponse(rpc.body, rpc.status, rpc.headers);
    }

    if (pathname === "/api/status") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
          Allow: "GET, HEAD",
        });
      }
      const status = await this.store.getStatus();
      return jsonResponse(
        { ...status, sessionId },
        200,
        {
          "X-Custodian-Epoch": String(status.revocationEpoch),
          "X-Custodian-Session": sessionId,
        },
        request.method
      );
    }

    if (pathname === "/api/delegations/enroll") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Use POST /api/delegations/enroll" }, 405, {
          Allow: "POST",
        });
      }
      const parsed = await readJsonBody(request);
      if (!parsed.ok) return parsed.response;
      const body =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as Record<string, unknown>)
          : {};
      const result = await this.store.enrollDelegation({
        label: typeof body.label === "string" ? body.label : undefined,
        humanPublicJwk: body.humanPublicJwk,
        agentPublicJwk: body.agentPublicJwk,
        humanProof: body.humanProof,
      });
      return jsonResponse(result, result.status, {
        "X-Custodian-Decision": result.ok ? "ALLOW" : "DENY",
        "X-Custodian-Code": result.code,
        "X-Custodian-Epoch": String(result.epoch),
      });
    }

    if (pathname === "/api/invoke") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Use POST /api/invoke" }, 405, {
          Allow: "POST",
        });
      }
      const parsed = await readJsonBody(request);
      if (!parsed.ok) return parsed.response;
      const body =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as Record<string, unknown>)
          : {};
      const result = await this.store.invokeOperation({
        delegationId: typeof body.delegationId === "string" ? body.delegationId : "",
        opId: typeof body.opId === "string" ? body.opId : "",
        argsJson: typeof body.argsJson === "string" ? body.argsJson : "",
        humanPublicJwk: body.humanPublicJwk,
        agentPublicJwk: body.agentPublicJwk,
        humanProof: body.humanProof,
        agentProof: body.agentProof,
        route: "/api/invoke",
        toolName: "invoke_operation",
        rawEnvelope: body,
      });
      return jsonResponse(result, result.status, {
        "X-Custodian-Decision": result.decision,
        "X-Custodian-Code": result.code,
        "X-Custodian-Epoch": String(result.epoch),
        "X-Custodian-Canary-Clean": result.canaryClean ? "true" : "false",
      });
    }

    if (pathname === "/api/epoch/revoke") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Use POST /api/epoch/revoke" }, 405, {
          Allow: "POST",
        });
      }
      const result = this.store.bumpRevocationEpoch();
      return jsonResponse(result, 200, {
        "X-Custodian-Epoch": String(result.revocationEpoch),
        "X-Custodian-Code": "EPOCH_BUMPED",
      });
    }

    if (pathname === "/api/canary/scan") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Use POST /api/canary/scan" }, 405, {
          Allow: "POST",
        });
      }
      const parsed = await readJsonBody(request);
      if (!parsed.ok) return parsed.response;
      const body =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as Record<string, unknown>)
          : {};
      const rawSamples = Array.isArray(body.samples) ? body.samples : [];
      const samples = rawSamples
        .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
        .map((item, idx) => ({
          location: typeof item.location === "string" ? item.location : `sample-${idx}`,
          text: typeof item.text === "string" ? item.text : JSON.stringify(item.text ?? ""),
        }));
      const result = await this.store.scanCanaryAcrossResponses(samples);
      return jsonResponse(result, 200, {
        "X-Custodian-Canary-Clean": result.scan.clean ? "true" : "false",
      });
    }

    if (pathname === "/api/reset") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Use POST /api/reset" }, 405, {
          Allow: "POST",
        });
      }
      const result = await this.store.resetAll();
      return jsonResponse(result, 200, {
        "X-Custodian-Epoch": String(result.revocationEpoch),
      });
    }

    return jsonResponse({ ok: false, error: "Unknown CustodianLedger route", path: pathname }, 404);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname } = url;

      if (pathname === "/" || pathname === "/index.html") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
            Allow: "GET, HEAD",
          });
        }
        const assetRequest = new Request(
          new URL("/index.html", url.origin).toString(),
          {
            method: request.method,
            headers: request.headers,
          }
        );
        const assetResponse = await env.ASSETS.fetch(assetRequest);
        const headers = new Headers(assetResponse.headers);
        headers.set("Cache-Control", "no-cache");
        applySecurityHeaders(headers, { isHtml: true });
        return new Response(request.method === "HEAD" ? null : assetResponse.body, {
          status: assetResponse.status,
          statusText: assetResponse.statusText,
          headers,
        });
      }

      if (pathname === "/api/capabilities") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405, {
            Allow: "GET, HEAD",
          });
        }
        const opId = url.searchParams.get("opId");
        if (opId) {
          const op = getFixedOperation(opId);
          if (!op) {
            return jsonResponse(
              { ok: false, code: "OPERATION_NOT_ALLOWLISTED", error: `Unknown opId '${opId}'` },
              403,
              {},
              request.method
            );
          }
          return jsonResponse({ ok: true, operation: op }, 200, {}, request.method);
        }
        const query = url.searchParams.get("q") || "";
        return jsonResponse(
          {
            ok: true,
            tools: NARROW_MCP_TOOLS,
            operations: query ? searchFixedOperations(query) : FIXED_OPERATIONS,
          },
          200,
          {},
          request.method
        );
      }

      if (
        pathname === "/mcp" ||
        pathname === "/api/status" ||
        pathname === "/api/delegations/enroll" ||
        pathname === "/api/invoke" ||
        pathname === "/api/epoch/revoke" ||
        pathname === "/api/canary/scan" ||
        pathname === "/api/reset"
      ) {
        const sessionId = resolveSessionId(request, url);
        const stub = env.CUSTODIAN_LEDGER.get(env.CUSTODIAN_LEDGER.idFromName(sessionId));
        return await stub.fetch(request);
      }

      if (pathname.startsWith("/api/")) {
        return jsonResponse(
          { ok: false, error: "Unknown API endpoint", path: pathname },
          404,
          {},
          request.method
        );
      }

      // Dedicated browser Worker scripts served with explicit CSP policies
      if (
        pathname === "/workers/secret-custodian.js" ||
        pathname === "/workers/secret-custodian-permissive.js"
      ) {
        const assetPath = "/workers/secret-custodian.js";
        const assetReq = new Request(new URL(assetPath, url.origin).toString(), {
          method: request.method,
          headers: request.headers,
        });
        const assetResponse = await env.ASSETS.fetch(assetReq);
        const headers = new Headers(assetResponse.headers);
        const workerCsp =
          pathname === "/workers/secret-custodian.js"
            ? LOCKED_WORKER_CSP
            : PERMISSIVE_WORKER_CSP;
        applySecurityHeaders(headers, { workerCsp });
        headers.set("Cache-Control", "no-cache");
        headers.set("Content-Type", "application/javascript; charset=utf-8");
        headers.set(
          "X-Worker-Policy-Mode",
          pathname === "/workers/secret-custodian.js" ? "locked" : "permissive-probe"
        );
        return new Response(request.method === "HEAD" ? null : assetResponse.body, {
          status: assetResponse.status,
          statusText: assetResponse.statusText,
          headers,
        });
      }

      const assetResponse = await env.ASSETS.fetch(request);
      const headers = new Headers(assetResponse.headers);
      applySecurityHeaders(headers);
      if (
        pathname === "/app.js" ||
        pathname === "/styles.css" ||
        (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
      ) {
        headers.set("Cache-Control", "no-cache");
      }
      return new Response(request.method === "HEAD" ? null : assetResponse.body, {
        status: assetResponse.status,
        statusText: assetResponse.statusText,
        headers,
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "unhandled worker error",
          error: error instanceof Error ? error.message : String(error),
        })
      );
      return jsonResponse({ ok: false, error: "Internal server error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
