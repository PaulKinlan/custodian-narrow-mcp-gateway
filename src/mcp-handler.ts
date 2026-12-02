import type { CustodianLedgerStore } from "./custodian-ledger.ts";
import {
  FIXED_OPERATIONS,
  getFixedOperation,
  searchFixedOperations,
} from "./operations.ts";

export const MCP_PROTOCOL_VERSION = "2025-03-26";

export const NARROW_MCP_TOOLS = [
  {
    name: "search_capabilities",
    description:
      "Search the fixed Custodian operation catalog by keyword. Returns non-secret operation descriptors only; never exposes provider tokens.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        query: {
          type: "string",
          description: "Optional search substring (e.g. github, release, deepseek).",
        },
      },
    },
  },
  {
    name: "describe_operation",
    description:
      "Inspect the exact input schema, fixed upstream target, and projected output fields for one allowlisted operation.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["opId"],
      properties: {
        opId: {
          type: "string",
          enum: FIXED_OPERATIONS.map((op) => op.opId),
        },
      },
    },
  },
  {
    name: "connection_status",
    description:
      "Report CustodianLedger Durable Object state: active revocationEpoch, upstream readiness, non-reversible canary fingerprint, and delegation counts.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
  {
    name: "invoke_operation",
    description:
      "Invoke one fixed allowlisted operation after verifying dual P-256 WebCrypto proofs (humanProof + byte-bound agentProof), revocationEpoch, and single-use SQLite nonce. Upstream credential is injected strictly inside the Durable Object boundary.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: [
        "delegationId",
        "opId",
        "argsJson",
        "humanPublicJwk",
        "agentPublicJwk",
        "humanProof",
        "agentProof",
      ],
      properties: {
        delegationId: { type: "string" },
        opId: { type: "string", enum: FIXED_OPERATIONS.map((op) => op.opId) },
        argsJson: {
          type: "string",
          description: "Exact JSON string whose canonical digest is signed in agentProof.",
        },
        humanPublicJwk: { type: "object" },
        agentPublicJwk: { type: "object" },
        humanProof: { type: "object" },
        agentProof: { type: "object" },
      },
    },
  },
] as const;

export interface McpRpcResponse {
  status: number;
  body: Record<string, unknown> | null;
  headers: Record<string, string>;
}

function rpcOk(id: unknown, result: unknown): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    result,
  };
}

function rpcError(
  id: unknown,
  code: number,
  message: string,
  data?: Record<string, unknown>
): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error: data ? { code, message, data } : { code, message },
  };
}

export async function handleMcpJsonRpc(
  payload: unknown,
  store: CustodianLedgerStore,
  sessionId: string
): Promise<McpRpcResponse> {
  const baseHeaders: Record<string, string> = {
    "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
    "Mcp-Session-Id": sessionId,
    "X-Custodian-Gateway": "narrow-4-tool-mcp",
  };

  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return {
      status: 400,
      body: rpcError(null, -32600, "Invalid JSON-RPC 2.0 request object"),
      headers: baseHeaders,
    };
  }

  const req = payload as Record<string, unknown>;
  const id = req.id;
  const method = typeof req.method === "string" ? req.method : "";
  const params =
    req.params && typeof req.params === "object" && !Array.isArray(req.params)
      ? (req.params as Record<string, unknown>)
      : {};

  if (req.jsonrpc !== "2.0" || !method) {
    return {
      status: 400,
      body: rpcError(id, -32600, "JSON-RPC 2.0 'jsonrpc' and 'method' are required"),
      headers: baseHeaders,
    };
  }

  if (method === "notifications/initialized") {
    return {
      status: 202,
      body: null,
      headers: baseHeaders,
    };
  }

  if (method === "ping") {
    return {
      status: 200,
      body: rpcOk(id, {}),
      headers: baseHeaders,
    };
  }

  if (method === "initialize") {
    return {
      status: 200,
      body: rpcOk(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "custodian-narrow-mcp-gateway",
          version: "1.0.0",
        },
      }),
      headers: baseHeaders,
    };
  }

  if (method === "tools/list") {
    return {
      status: 200,
      body: rpcOk(id, {
        tools: NARROW_MCP_TOOLS,
      }),
      headers: baseHeaders,
    };
  }

  if (method === "tools/call") {
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments &&
      typeof params.arguments === "object" &&
      !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    if (toolName === "search_capabilities") {
      const query = typeof toolArgs.query === "string" ? toolArgs.query : "";
      const matches = searchFixedOperations(query).map((op) => ({
        opId: op.opId,
        provider: op.provider,
        httpMethod: op.httpMethod,
        fixedUpstreamTarget: op.fixedUpstreamTarget,
        description: op.description,
      }));
      const structured = {
        ok: true,
        tool: "search_capabilities",
        query,
        count: matches.length,
        operations: matches,
      };
      return {
        status: 200,
        body: rpcOk(id, {
          content: [{ type: "text", text: JSON.stringify(structured, null, 2) }],
          structuredContent: structured,
          isError: false,
        }),
        headers: {
          ...baseHeaders,
          "X-Custodian-Decision": "ALLOW",
          "X-Custodian-Code": "CAPABILITIES_LISTED",
        },
      };
    }

    if (toolName === "describe_operation") {
      const opId = typeof toolArgs.opId === "string" ? toolArgs.opId : "";
      const descriptor = getFixedOperation(opId);
      if (!descriptor) {
        const structured = {
          ok: false,
          code: "OPERATION_NOT_ALLOWLISTED",
          detail: `Operation '${opId}' does not exist in the fixed Custodian catalog.`,
        };
        return {
          status: 403,
          body: rpcOk(id, {
            content: [{ type: "text", text: JSON.stringify(structured, null, 2) }],
            structuredContent: structured,
            isError: true,
          }),
          headers: {
            ...baseHeaders,
            "X-Custodian-Decision": "DENY",
            "X-Custodian-Code": "OPERATION_NOT_ALLOWLISTED",
          },
        };
      }
      const structured = {
        ok: true,
        tool: "describe_operation",
        operation: descriptor,
      };
      return {
        status: 200,
        body: rpcOk(id, {
          content: [{ type: "text", text: JSON.stringify(structured, null, 2) }],
          structuredContent: structured,
          isError: false,
        }),
        headers: {
          ...baseHeaders,
          "X-Custodian-Decision": "ALLOW",
          "X-Custodian-Code": "OPERATION_DESCRIBED",
        },
      };
    }

    if (toolName === "connection_status") {
      const status = await store.getStatus();
      const structured = {
        ok: true,
        tool: "connection_status",
        revocationEpoch: status.revocationEpoch,
        upstreamConnected: status.upstreamConnected,
        canaryFingerprint: status.canaryFingerprint,
        canaryStoredInDoSqlite: status.canaryStoredInDoSqlite,
        delegationCount: status.delegationCount,
        activeDelegations: status.activeDelegations,
        consumedNonceCount: status.consumedNonceCount,
        auditCount: status.auditCount,
      };
      return {
        status: 200,
        body: rpcOk(id, {
          content: [{ type: "text", text: JSON.stringify(structured, null, 2) }],
          structuredContent: structured,
          isError: false,
        }),
        headers: {
          ...baseHeaders,
          "X-Custodian-Decision": "ALLOW",
          "X-Custodian-Epoch": String(status.revocationEpoch),
        },
      };
    }

    if (toolName === "invoke_operation") {
      const result = await store.invokeOperation({
        delegationId:
          typeof toolArgs.delegationId === "string" ? toolArgs.delegationId : "",
        opId: typeof toolArgs.opId === "string" ? toolArgs.opId : "",
        argsJson: typeof toolArgs.argsJson === "string" ? toolArgs.argsJson : "",
        humanPublicJwk: toolArgs.humanPublicJwk,
        agentPublicJwk: toolArgs.agentPublicJwk,
        humanProof: toolArgs.humanProof,
        agentProof: toolArgs.agentProof,
        route: "/mcp",
        toolName: "invoke_operation",
        rawEnvelope: toolArgs,
      });

      return {
        status: result.status,
        body: rpcOk(id, {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
          isError: !result.ok,
        }),
        headers: {
          ...baseHeaders,
          "X-Custodian-Decision": result.decision,
          "X-Custodian-Code": result.code,
          "X-Custodian-Epoch": String(result.epoch),
          "X-Custodian-Canary-Clean": result.canaryClean ? "true" : "false",
        },
      };
    }

    return {
      status: 403,
      body: rpcError(id, -32601, `Unknown MCP tool '${toolName}'. Only 4 fixed tools exist.`, {
        allowedTools: NARROW_MCP_TOOLS.map((t) => t.name),
      }),
      headers: {
        ...baseHeaders,
        "X-Custodian-Decision": "DENY",
        "X-Custodian-Code": "TOOL_NOT_ALLOWLISTED",
      },
    };
  }

  return {
    status: 400,
    body: rpcError(id, -32601, `Unsupported MCP JSON-RPC method '${method}'`),
    headers: baseHeaders,
  };
}
