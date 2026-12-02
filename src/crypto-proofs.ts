const TEXT_ENCODER = new TextEncoder();

export interface P256PublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

export interface HumanDelegationPayload {
  agentJwkThumbprint: string;
  allowedOps: string[];
  maxCalls: number;
  epoch: number;
  exp: number;
}

export interface HumanProofEnvelope {
  payload: HumanDelegationPayload;
  signature: string;
}

export interface AgentProofEnvelope {
  opId: string;
  argsJson: string;
  nonce: string;
  epoch: number;
  ts: number;
  digestHex: string;
  signature: string;
}

export interface CanaryScanMatch {
  pattern: string;
  location: string;
}

export interface CanaryScanResult {
  clean: boolean;
  scannedBytes: number;
  patternsChecked: number;
  leaksFound: number;
  matches: CanaryScanMatch[];
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(input: string): Uint8Array {
  if (typeof input !== "string" || !/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error("Invalid base64url encoding");
  }
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  const base64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function sha256Bytes(data: string | Uint8Array): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? TEXT_ENCODER.encode(data) : data;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  return bytesToHex(await sha256Bytes(data));
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => record[k] !== undefined)
    .sort();
  return (
    "{" +
    keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(record[k])}`).join(",") +
    "}"
  );
}

export function isValidP256PublicJwk(input: unknown): input is P256PublicJwk {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return false;
  }
  const jwk = input as Record<string, unknown>;
  if (jwk.kty !== "EC" || jwk.crv !== "P-256") return false;
  if (typeof jwk.x !== "string" || typeof jwk.y !== "string") return false;
  if ("d" in jwk && jwk.d !== undefined) return false;
  if (!/^[A-Za-z0-9_-]{40,48}$/.test(jwk.x)) return false;
  if (!/^[A-Za-z0-9_-]{40,48}$/.test(jwk.y)) return false;
  try {
    const xBytes = base64UrlToBytes(jwk.x);
    const yBytes = base64UrlToBytes(jwk.y);
    return xBytes.byteLength === 32 && yBytes.byteLength === 32;
  } catch {
    return false;
  }
}

export function normalizeP256PublicJwk(jwk: P256PublicJwk): P256PublicJwk {
  return {
    kty: "EC",
    crv: "P-256",
    x: jwk.x,
    y: jwk.y,
  };
}

/**
 * Computes RFC 7638 JWK Thumbprint (base64url(SHA-256(canonical EC members))).
 */
export async function computeJwkThumbprint(jwk: P256PublicJwk): Promise<string> {
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  const hash = await sha256Bytes(canonical);
  return bytesToBase64Url(hash);
}

export function normalizeHumanPayload(
  payload: HumanDelegationPayload
): HumanDelegationPayload {
  const uniqueOps = Array.from(
    new Set(
      (Array.isArray(payload.allowedOps) ? payload.allowedOps : [])
        .map((op) => String(op).trim())
        .filter((op) => op.length > 0)
    )
  ).sort();
  return {
    agentJwkThumbprint: String(payload.agentJwkThumbprint || ""),
    allowedOps: uniqueOps,
    maxCalls: Math.floor(Number(payload.maxCalls)),
    epoch: Math.floor(Number(payload.epoch)),
    exp: Math.floor(Number(payload.exp)),
  };
}

export function buildHumanProofCanonicalString(
  payload: HumanDelegationPayload
): string {
  const normalized = normalizeHumanPayload(payload);
  return canonicalJson({
    agentJwkThumbprint: normalized.agentJwkThumbprint,
    allowedOps: normalized.allowedOps,
    epoch: normalized.epoch,
    exp: normalized.exp,
    maxCalls: normalized.maxCalls,
  });
}

export function buildAgentProofCanonicalString(fields: {
  opId: string;
  argsJson: string;
  nonce: string;
  epoch: number;
  ts: number;
}): string {
  return canonicalJson({
    argsJson: String(fields.argsJson),
    epoch: Math.floor(Number(fields.epoch)),
    nonce: String(fields.nonce),
    opId: String(fields.opId),
    ts: Math.floor(Number(fields.ts)),
  });
}

export async function computeAgentProofDigestHex(fields: {
  opId: string;
  argsJson: string;
  nonce: string;
  epoch: number;
  ts: number;
}): Promise<string> {
  return sha256Hex(buildAgentProofCanonicalString(fields));
}

export async function importP256VerifyKey(jwk: P256PublicJwk): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    normalizeP256PublicJwk(jwk),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
}

export async function verifyP256Signature(
  publicJwk: P256PublicJwk,
  canonicalMessage: string,
  signatureBase64Url: string
): Promise<boolean> {
  try {
    const key = await importP256VerifyKey(publicJwk);
    const sigBytes = base64UrlToBytes(signatureBase64Url);
    if (sigBytes.byteLength !== 64) {
      return false;
    }
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    const msgBytes = TEXT_ENCODER.encode(canonicalMessage);
    const msgCopy = new Uint8Array(msgBytes.byteLength);
    msgCopy.set(msgBytes);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      sigCopy,
      msgCopy
    );
  } catch {
    return false;
  }
}

export async function generateP256KeyPair(extractable = false): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    extractable,
    ["sign", "verify"]
  );
}

export async function exportP256PublicJwk(publicKey: CryptoKey): Promise<P256PublicJwk> {
  const jwk = (await crypto.subtle.exportKey("jwk", publicKey)) as JsonWebKey;
  if (!isValidP256PublicJwk(jwk)) {
    throw new Error("Exported key is not a valid P-256 public JWK");
  }
  return normalizeP256PublicJwk(jwk);
}

export async function signCanonicalString(
  privateKey: CryptoKey,
  canonicalMessage: string
): Promise<string> {
  const msgBytes = TEXT_ENCODER.encode(canonicalMessage);
  const msgCopy = new Uint8Array(msgBytes.byteLength);
  msgCopy.set(msgBytes);
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    msgCopy
  );
  return bytesToBase64Url(new Uint8Array(signature));
}

export async function verifyHumanProof(
  humanPublicJwk: P256PublicJwk,
  proof: HumanProofEnvelope
): Promise<{ valid: boolean; canonical: string; normalized: HumanDelegationPayload }> {
  const normalized = normalizeHumanPayload(proof.payload);
  const canonical = buildHumanProofCanonicalString(normalized);
  const valid = await verifyP256Signature(humanPublicJwk, canonical, proof.signature);
  return { valid, canonical, normalized };
}

export async function verifyAgentProof(
  agentPublicJwk: P256PublicJwk,
  proof: AgentProofEnvelope
): Promise<{
  digestMatches: boolean;
  signatureValid: boolean;
  recomputedDigestHex: string;
  canonical: string;
}> {
  const canonical = buildAgentProofCanonicalString({
    opId: proof.opId,
    argsJson: proof.argsJson,
    nonce: proof.nonce,
    epoch: proof.epoch,
    ts: proof.ts,
  });
  const recomputedDigestHex = await sha256Hex(canonical);
  const digestMatches =
    typeof proof.digestHex === "string" &&
    proof.digestHex.toLowerCase() === recomputedDigestHex.toLowerCase();
  const signatureValid = await verifyP256Signature(
    agentPublicJwk,
    canonical,
    proof.signature
  );
  return {
    digestMatches,
    signatureValid,
    recomputedDigestHex,
    canonical,
  };
}

export function generateCanarySecret(): string {
  const raw = new Uint8Array(16);
  crypto.getRandomValues(raw);
  return `cst_canary_${bytesToHex(raw)}`;
}

export async function computeCanaryFingerprint(canarySecret: string): Promise<string> {
  const hex = await sha256Hex(`custodian-canary-fp:${canarySecret}`);
  return `sha256:${hex.slice(0, 16)}`;
}

/**
 * Scans serialized response bodies, headers, and receipts for any trace of the
 * Custodian-held upstream canary token or raw credential patterns.
 */
export function scanForCanaryLeak(
  samples: Array<{ location: string; text: string }>,
  canarySecret: string
): CanaryScanResult {
  const matches: CanaryScanMatch[] = [];
  let scannedBytes = 0;

  const canaryB64 = btoa(canarySecret);
  const canarySuffix = canarySecret.slice(-12);
  const regexChecks: Array<{ name: string; re: RegExp }> = [
    { name: "raw-canary-prefix", re: /cst_canary_[0-9a-f]{8,}/i },
    { name: "bearer-header-leak", re: /authorization\s*[:=]\s*["']?bearer\s+cst_/i },
    { name: "upstream-secret-var", re: /UPSTREAM_CANARY_TOKEN\s*[:=]\s*["']?cst_/i },
  ];

  const patternsChecked = regexChecks.length + 3;

  for (const sample of samples) {
    const text = String(sample.text ?? "");
    scannedBytes += TEXT_ENCODER.encode(text).byteLength;

    if (canarySecret && text.includes(canarySecret)) {
      matches.push({ pattern: "exact-canary-secret", location: sample.location });
    }
    if (canaryB64 && text.includes(canaryB64)) {
      matches.push({ pattern: "base64-canary-secret", location: sample.location });
    }
    if (canarySuffix && canarySuffix.length >= 12 && text.includes(canarySuffix)) {
      matches.push({ pattern: "canary-suffix-fragment", location: sample.location });
    }
    for (const check of regexChecks) {
      if (check.re.test(text)) {
        matches.push({ pattern: check.name, location: sample.location });
      }
    }
  }

  return {
    clean: matches.length === 0,
    scannedBytes,
    patternsChecked,
    leaksFound: matches.length,
    matches,
  };
}
