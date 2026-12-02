const TEXT_ENCODER = new TextEncoder();

export function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return (
    "{" +
    keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",") +
    "}"
  );
}

export async function sha256Bytes(data) {
  const bytes = typeof data === "string" ? TEXT_ENCODER.encode(data) : data;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

export async function sha256Hex(data) {
  return bytesToHex(await sha256Bytes(data));
}

export async function computeJwkThumbprint(jwk) {
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });
  return bytesToBase64Url(await sha256Bytes(canonical));
}

export async function generateNonExtractableP256Pair() {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"]
  );
  const rawJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const publicJwk = {
    kty: "EC",
    crv: "P-256",
    x: String(rawJwk.x || ""),
    y: String(rawJwk.y || ""),
  };
  const thumbprint = await computeJwkThumbprint(publicJwk);
  return {
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    publicJwk,
    thumbprint,
    extractable: keyPair.privateKey.extractable,
  };
}

export async function generateDualKeyPairs() {
  const [human, agent] = await Promise.all([
    generateNonExtractableP256Pair(),
    generateNonExtractableP256Pair(),
  ]);
  return { human, agent };
}

export function generateNonce(prefix = "nc") {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return `${prefix}_${bytesToHex(bytes)}`;
}

export function buildHumanProofCanonicalString(payload) {
  const uniqueOps = Array.from(
    new Set(
      (Array.isArray(payload.allowedOps) ? payload.allowedOps : [])
        .map((op) => String(op).trim())
        .filter((op) => op.length > 0)
    )
  ).sort();
  return canonicalJson({
    agentJwkThumbprint: String(payload.agentJwkThumbprint || ""),
    allowedOps: uniqueOps,
    epoch: Math.floor(Number(payload.epoch)),
    exp: Math.floor(Number(payload.exp)),
    maxCalls: Math.floor(Number(payload.maxCalls)),
  });
}

export function buildAgentProofCanonicalString(fields) {
  return canonicalJson({
    argsJson: String(fields.argsJson),
    epoch: Math.floor(Number(fields.epoch)),
    nonce: String(fields.nonce),
    opId: String(fields.opId),
    ts: Math.floor(Number(fields.ts)),
  });
}

export async function signCanonicalString(privateKey, canonicalMessage) {
  const msgBytes = TEXT_ENCODER.encode(canonicalMessage);
  const msgCopy = new Uint8Array(msgBytes.byteLength);
  msgCopy.set(msgBytes);
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    msgCopy
  );
  return bytesToBase64Url(new Uint8Array(sig));
}

export async function signHumanDelegation(humanPrivateKey, payload) {
  const normalizedPayload = {
    agentJwkThumbprint: String(payload.agentJwkThumbprint),
    allowedOps: Array.from(new Set(payload.allowedOps.map((s) => String(s).trim()))).sort(),
    maxCalls: Math.floor(Number(payload.maxCalls)),
    epoch: Math.floor(Number(payload.epoch)),
    exp: Math.floor(Number(payload.exp)),
  };
  const canonical = buildHumanProofCanonicalString(normalizedPayload);
  const signature = await signCanonicalString(humanPrivateKey, canonical);
  return {
    proof: {
      payload: normalizedPayload,
      signature,
    },
    canonical,
  };
}

export async function signAgentInvocation(agentPrivateKey, fields) {
  const cleanFields = {
    opId: String(fields.opId),
    argsJson: String(fields.argsJson),
    nonce: String(fields.nonce),
    epoch: Math.floor(Number(fields.epoch)),
    ts: Math.floor(Number(fields.ts)),
  };
  const canonical = buildAgentProofCanonicalString(cleanFields);
  const digestHex = await sha256Hex(canonical);
  const signature = await signCanonicalString(agentPrivateKey, canonical);
  return {
    proof: {
      ...cleanFields,
      digestHex,
      signature,
    },
    canonical,
  };
}

/**
 * Mutates exactly one byte inside a valid JSON string so it remains valid JSON
 * while breaking the SHA-256 digest bound into agentProof.
 */
export function tamperArgsOneByte(argsJson) {
  const src = String(argsJson || "{}");
  if (src.includes('"limit":2')) {
    return src.replace('"limit":2', '"limit":3');
  }
  if (src.includes('"limit": 2')) {
    return src.replace('"limit": 2', '"limit": 3');
  }
  const digitIdx = src.search(/[1-4]/);
  if (digitIdx !== -1) {
    const nextDigit = String(Number(src[digitIdx]) + 1);
    return src.slice(0, digitIdx) + nextDigit + src.slice(digitIdx + 1);
  }
  if (src === "{}") {
    return "{ }";
  }
  // Flip one lowercase letter inside a string value if no digit is present
  const idx = src.lastIndexOf('"');
  if (idx > 1) {
    const target = idx - 1;
    const replacement = src[target] === "x" ? "y" : "x";
    return src.slice(0, target) + replacement + src.slice(target + 1);
  }
  return `${src} `;
}

export function scanClientCanarySamples(samples) {
  const patterns = [
    { name: "raw-canary-prefix", re: /cst_canary_[0-9a-f]{8,}/i },
    { name: "bearer-canary-header", re: /authorization\s*[:=]\s*["']?bearer\s+cst_/i },
    { name: "env-secret-assignment", re: /UPSTREAM_CANARY_TOKEN\s*[:=]\s*["']?cst_/i },
  ];
  const matches = [];
  let scannedBytes = 0;
  for (const sample of samples) {
    const text = String(sample.text ?? "");
    scannedBytes += TEXT_ENCODER.encode(text).byteLength;
    for (const p of patterns) {
      if (p.re.test(text)) {
        matches.push({ location: sample.location, pattern: p.name });
      }
    }
  }
  return {
    clean: matches.length === 0,
    scannedBytes,
    patternsChecked: patterns.length,
    leaksFound: matches.length,
    matches,
  };
}
