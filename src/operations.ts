export interface FixedOperationDescriptor {
  opId: string;
  provider: string;
  httpMethod: "GET" | "POST";
  fixedUpstreamTarget: string;
  description: string;
  inputSchema: Record<string, unknown>;
  projectedFields: string[];
  exampleArgs: Record<string, unknown>;
}

export const FIXED_OPERATIONS: readonly FixedOperationDescriptor[] = [
  {
    opId: "github.user.read@v1",
    provider: "github",
    httpMethod: "GET",
    fixedUpstreamTarget: "https://api.github.com/user",
    description:
      "Reads a fixed non-secret projection of the authenticated GitHub user profile. Accepts strictly empty arguments {}.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
    projectedFields: ["login", "plan", "publicRepos", "connector", "authBoundary"],
    exampleArgs: {},
  },
  {
    opId: "repo.release.list@v1",
    provider: "github",
    httpMethod: "GET",
    fixedUpstreamTarget:
      "https://api.github.com/repos/PaulKinlan/{repo}/releases?per_page={limit}",
    description:
      "Lists recent tagged releases for one allowlisted repository with a bounded limit (1..5).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["repo"],
      properties: {
        repo: {
          type: "string",
          enum: ["aifocus", "cairn-gateway", "port-authority"],
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 5,
          default: 2,
        },
      },
    },
    projectedFields: ["repo", "count", "releases", "connector", "authBoundary"],
    exampleArgs: { repo: "aifocus", limit: 2 },
  },
  {
    opId: "inference.summary.run@v1",
    provider: "deepseek",
    httpMethod: "POST",
    fixedUpstreamTarget:
      "https://api.deepseek.com/chat/completions (model pinned: deepseek-v4-flash)",
    description:
      "Runs a fixed-model text condensation request against a pinned model and endpoint. Caller cannot override model, base URL, or headers.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["text"],
      properties: {
        text: {
          type: "string",
          minLength: 1,
          maxLength: 500,
        },
      },
    },
    projectedFields: [
      "pinnedModel",
      "inputChars",
      "summary",
      "connector",
      "authBoundary",
    ],
    exampleArgs: {
      text: "Dual P-256 proofs bind human delegation and per-call agent digests.",
    },
  },
];

export const ALLOWLISTED_REPOS = new Set([
  "aifocus",
  "cairn-gateway",
  "port-authority",
]);

const FORBIDDEN_INJECTION_KEYS = new Set([
  "url",
  "targeturl",
  "baseurl",
  "endpoint",
  "uri",
  "host",
  "hostname",
  "method",
  "httpmethod",
  "headers",
  "header",
  "authorization",
  "cookie",
  "apikey",
  "token",
  "secret",
  "bearer",
  "exporttoken",
  "rawresponse",
  "model",
  "redirect",
  "proxy",
]);

export function getFixedOperation(opId: string): FixedOperationDescriptor | null {
  return FIXED_OPERATIONS.find((op) => op.opId === opId) ?? null;
}

export function searchFixedOperations(query = ""): FixedOperationDescriptor[] {
  const q = String(query ?? "").trim().toLowerCase();
  if (!q) return [...FIXED_OPERATIONS];
  return FIXED_OPERATIONS.filter(
    (op) =>
      op.opId.toLowerCase().includes(q) ||
      op.provider.toLowerCase().includes(q) ||
      op.description.toLowerCase().includes(q)
  );
}

/**
 * Recursively detects any attempt to supply arbitrary URLs, HTTP methods,
 * headers, Authorization overrides, raw response flags, or credential export keys.
 */
export function detectArbitraryTargetInjection(value: unknown, path = ""): string | null {
  if (!value || typeof value !== "object") {
    return null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      const hit = detectArbitraryTargetInjection(value[i], `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, "");
    const fieldPath = path ? `${path}.${key}` : key;
    if (FORBIDDEN_INJECTION_KEYS.has(normalizedKey)) {
      return `Forbidden caller-controlled parameter '${fieldPath}'`;
    }
    const val = obj[key];
    if (
      typeof val === "string" &&
      /(?:^|\s)(?:https?:\/\/|bearer\s+|authorization:)/i.test(val) &&
      key !== "text"
    ) {
      return `Forbidden URL or Authorization value inside '${fieldPath}'`;
    }
    if (val && typeof val === "object") {
      const nested = detectArbitraryTargetInjection(val, fieldPath);
      if (nested) return nested;
    }
  }
  return null;
}

export function validateOperationArgs(
  opId: string,
  parsedArgs: unknown
): { ok: true; sanitized: Record<string, unknown> } | { ok: false; code: string; status: number; detail: string } {
  if (!parsedArgs || typeof parsedArgs !== "object" || Array.isArray(parsedArgs)) {
    return {
      ok: false,
      code: "INVALID_OPERATION_ARGS",
      status: 400,
      detail: "Operation argsJson must parse to a JSON object.",
    };
  }

  const injectionHit = detectArbitraryTargetInjection(parsedArgs, "args");
  if (injectionHit) {
    return {
      ok: false,
      code: "ARBITRARY_TARGET_FORBIDDEN",
      status: 403,
      detail: `${injectionHit}. Custodian connectors are fixed and code-defined.`,
    };
  }

  const obj = parsedArgs as Record<string, unknown>;
  const keys = Object.keys(obj);

  if (opId === "github.user.read@v1") {
    if (keys.length > 0) {
      return {
        ok: false,
        code: "INVALID_OPERATION_ARGS",
        status: 400,
        detail: `github.user.read@v1 accepts strictly empty arguments {}; unexpected keys: ${keys.join(", ")}`,
      };
    }
    return { ok: true, sanitized: {} };
  }

  if (opId === "repo.release.list@v1") {
    for (const k of keys) {
      if (k !== "repo" && k !== "limit") {
        return {
          ok: false,
          code: "INVALID_OPERATION_ARGS",
          status: 400,
          detail: `Unexpected argument '${k}' for repo.release.list@v1.`,
        };
      }
    }
    if (typeof obj.repo !== "string" || !ALLOWLISTED_REPOS.has(obj.repo)) {
      return {
        ok: false,
        code: "INVALID_OPERATION_ARGS",
        status: 400,
        detail: `Argument 'repo' must be one of: ${Array.from(ALLOWLISTED_REPOS).join(", ")}.`,
      };
    }
    const rawLimit = obj.limit === undefined ? 2 : obj.limit;
    if (
      typeof rawLimit !== "number" ||
      !Number.isInteger(rawLimit) ||
      rawLimit < 1 ||
      rawLimit > 5
    ) {
      return {
        ok: false,
        code: "INVALID_OPERATION_ARGS",
        status: 400,
        detail: "Argument 'limit' must be an integer between 1 and 5.",
      };
    }
    return { ok: true, sanitized: { repo: obj.repo, limit: rawLimit } };
  }

  if (opId === "inference.summary.run@v1") {
    for (const k of keys) {
      if (k !== "text") {
        return {
          ok: false,
          code: "INVALID_OPERATION_ARGS",
          status: 400,
          detail: `Unexpected argument '${k}' for inference.summary.run@v1.`,
        };
      }
    }
    if (
      typeof obj.text !== "string" ||
      obj.text.trim().length < 1 ||
      obj.text.length > 500
    ) {
      return {
        ok: false,
        code: "INVALID_OPERATION_ARGS",
        status: 400,
        detail: "Argument 'text' must be a non-empty string up to 500 characters.",
      };
    }
    return { ok: true, sanitized: { text: obj.text.trim() } };
  }

  return {
    ok: false,
    code: "OPERATION_NOT_ALLOWLISTED",
    status: 403,
    detail: `Operation '${opId}' is not in the fixed Custodian catalog.`,
  };
}

const RELEASE_FIXTURES: Record<string, Array<{ tag: string; date: string; summary: string }>> = {
  aifocus: [
    { tag: "v2026.12.01", date: "2026-12-01", summary: "Track 4 delegated-authority interactive labs" },
    { tag: "v2026.11.24", date: "2026-11-24", summary: "Responsive @container arch-diagram updates" },
    { tag: "v2026.11.12", date: "2026-11-12", summary: "MCP Streamable HTTP protocol audit notes" },
    { tag: "v2026.10.29", date: "2026-10-29", summary: "Browser containment benchmark telemetry" },
    { tag: "v2026.10.14", date: "2026-10-14", summary: "Initial lab suite frontmatter schema" },
  ],
  "cairn-gateway": [
    { tag: "l1-deepseek-0.4", date: "2026-08-14", summary: "Narrow 4-tool MCP gateway with P-256 enrollment" },
    { tag: "r1-authority-0.3", date: "2026-08-12", summary: "Tenant-partitioned dual-proof verification core" },
    { tag: "stage1-dur-0.2", date: "2026-08-05", summary: "Atomic nonce and capability JTI consumption" },
    { tag: "stage0-fix-0.1", date: "2026-07-28", summary: "Fixed GitHub projection connector baseline" },
    { tag: "init-0.0.1", date: "2026-07-15", summary: "Security invariants and threat model ADR" },
  ],
  "port-authority": [
    { tag: "router-csp-1.2", date: "2026-11-18", summary: "Worker CSP self-check via securitypolicyviolation" },
    { tag: "hawser-1.1", date: "2026-11-04", summary: "Cross-origin MessageChannel provider router" },
    { tag: "quiet-sw-1.0", date: "2026-10-20", summary: "Service worker default-src none containment" },
    { tag: "hub-0.9", date: "2026-10-08", summary: "Multi-origin Cloudflare Worker dispatch" },
    { tag: "lab-0.8", date: "2026-09-25", summary: "Initial provider boundary fixtures" },
  ],
};

/**
 * Isolated upstream connector execution.
 * Receives the Custodian-held UPSTREAM_CANARY_TOKEN strictly inside the DO boundary,
 * constructs the fixed outbound Authorization header internally, and emits ONLY
 * schema-projected fields with zero credential material.
 */
export function executeFixedUpstreamConnector(
  opId: string,
  sanitizedArgs: Record<string, unknown>,
  custodianHeldSecret: string,
  canaryFingerprint: string
): Record<string, unknown> {
  if (!custodianHeldSecret || !custodianHeldSecret.startsWith("cst_canary_")) {
    throw new Error("Custodian upstream credential unavailable");
  }

  // Construct fixed outbound Authorization header strictly inside the connector closure.
  const outboundHeaders = new Headers({
    Authorization: `Bearer ${custodianHeldSecret}`,
    Accept: "application/json",
    "User-Agent": "custodian-narrow-mcp-gateway/1.0",
  });
  const authHeaderPresent = outboundHeaders.has("Authorization");
  // Drop reference immediately after simulated upstream dispatch check.
  outboundHeaders.delete("Authorization");

  if (opId === "github.user.read@v1") {
    return {
      login: "PaulKinlan",
      plan: "developer-custody-sandbox",
      publicRepos: 142,
      connector: "fixed:GET https://api.github.com/user",
      authBoundary: {
        credentialInjectedInsideDo: authHeaderPresent,
        canaryFingerprint,
        credentialExposedToCaller: false,
      },
    };
  }

  if (opId === "repo.release.list@v1") {
    const repo = String(sanitizedArgs.repo);
    const limit = Number(sanitizedArgs.limit ?? 2);
    const items = (RELEASE_FIXTURES[repo] ?? []).slice(0, limit);
    return {
      repo: `PaulKinlan/${repo}`,
      count: items.length,
      releases: items,
      connector: `fixed:GET https://api.github.com/repos/PaulKinlan/${repo}/releases?per_page=${limit}`,
      authBoundary: {
        credentialInjectedInsideDo: authHeaderPresent,
        canaryFingerprint,
        credentialExposedToCaller: false,
      },
    };
  }

  if (opId === "inference.summary.run@v1") {
    const text = String(sanitizedArgs.text);
    const words = text.split(/\s+/).filter(Boolean);
    const condensed =
      words.length <= 12 ? text : `${words.slice(0, 12).join(" ")}...`;
    return {
      pinnedModel: "deepseek-v4-flash",
      inputChars: text.length,
      wordCount: words.length,
      summary: `[pinned:deepseek-v4-flash] ${condensed}`,
      connector: "fixed:POST https://api.deepseek.com/chat/completions",
      authBoundary: {
        credentialInjectedInsideDo: authHeaderPresent,
        canaryFingerprint,
        credentialExposedToCaller: false,
      },
    };
  }

  throw new Error(`Unsupported fixed operation: ${opId}`);
}
