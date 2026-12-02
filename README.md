# Custodian Narrow MCP Gateway

Interactive Track 4 (`delegated-authority`) Cloudflare Worker workbench demonstrating narrow 4-tool MCP custody, dual non-extractable ECDSA P-256 WebCrypto proofs, Durable Object SQLite state (`CustodianLedger`), and browser Dedicated Worker CSP self-verification.

- Live deployment: `https://custodian-narrow-mcp-gateway.kinlan-test.workers.dev/`
- Architecture lineage: [cairn-gateway](https://github.com/PaulKinlan) (4-tool narrow MCP front door + P-256 dual-proof invariants) and [port-authority](https://github.com/PaulKinlan) (Worker CSP `securitypolicyviolation.originalPolicy` self-check).

## Architecture

1. **Narrow 4-Tool Streamable HTTP MCP Gateway (`/mcp`, protocol `2025-03-26`)**:
   - `search_capabilities`: searches fixed allowlisted operations.
   - `describe_operation`: inspects input schema, fixed upstream destination, and projected fields.
   - `connection_status`: reports active `revocationEpoch`, non-reversible canary fingerprint (`sha256:...`), and ledger counts.
   - `invoke_operation`: executes one fixed operation only after validating all cryptographic, epoch, nonce, and argument bounds.
2. **Durable Object SQLite State (`CustodianLedger`)**:
   - Persists delegations, monotonic `revocationEpoch`, atomic single-use `consumed_nonces`, metadata-allowlisted `audit_log`, and `UPSTREAM_CANARY_TOKEN` (never returned in HTTP responses or error receipts).
3. **Dual ECDSA P-256 WebCrypto Proofs**:
   - `HumanApprovalKey` signs `{ agentJwkThumbprint, allowedOps, maxCalls, epoch, exp }`.
   - `AgentSessionKey` signs the canonical SHA-256 digest of `{ opId, argsJson, nonce, epoch, ts }`.
   - Distinct RFC 7638 thumbprints are enforced on enrollment and invocation (`403 KEY_COLLAPSE_FORBIDDEN`).
4. **Browser Worker CSP Self-Check (`/workers/secret-custodian.js`)**:
   - Served with `Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'`.
   - Probes a blocked cross-origin URL and verifies `securitypolicyviolation.originalPolicy` before accepting `AgentSessionKey` or dispatching `/mcp` calls.

## Development & Verification

```sh
npx wrangler types
npm run check
npx wrangler deploy
```
