export interface BrowserP256PublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

export interface GeneratedKeyRecord {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: BrowserP256PublicJwk;
  thumbprint: string;
  extractable: boolean;
}

export interface HumanDelegationPayload {
  agentJwkThumbprint: string;
  allowedOps: string[];
  maxCalls: number;
  epoch: number;
  exp: number;
}

export interface SignedHumanDelegation {
  proof: {
    payload: HumanDelegationPayload;
    signature: string;
  };
  canonical: string;
}

export interface AgentInvocationFields {
  opId: string;
  argsJson: string;
  nonce: string;
  epoch: number;
  ts: number;
}

export interface SignedAgentInvocation {
  proof: AgentInvocationFields & {
    digestHex: string;
    signature: string;
  };
  canonical: string;
}

export interface ClientCanaryScanResult {
  clean: boolean;
  scannedBytes: number;
  patternsChecked: number;
  leaksFound: number;
  matches: Array<{ location: string; pattern: string }>;
}

export function bytesToBase64Url(bytes: Uint8Array): string;
export function bytesToHex(bytes: Uint8Array): string;
export function canonicalJson(value: unknown): string;
export function sha256Bytes(data: string | Uint8Array): Promise<Uint8Array>;
export function sha256Hex(data: string | Uint8Array): Promise<string>;
export function computeJwkThumbprint(jwk: BrowserP256PublicJwk): Promise<string>;
export function generateNonExtractableP256Pair(): Promise<GeneratedKeyRecord>;
export function generateDualKeyPairs(): Promise<{
  human: GeneratedKeyRecord;
  agent: GeneratedKeyRecord;
}>;
export function generateNonce(prefix?: string): string;
export function buildHumanProofCanonicalString(payload: HumanDelegationPayload): string;
export function buildAgentProofCanonicalString(fields: AgentInvocationFields): string;
export function signCanonicalString(
  privateKey: CryptoKey,
  canonicalMessage: string
): Promise<string>;
export function signHumanDelegation(
  humanPrivateKey: CryptoKey,
  payload: HumanDelegationPayload
): Promise<SignedHumanDelegation>;
export function signAgentInvocation(
  agentPrivateKey: CryptoKey,
  fields: AgentInvocationFields
): Promise<SignedAgentInvocation>;
export function tamperArgsOneByte(argsJson: string): string;
export function scanClientCanarySamples(
  samples: Array<{ location: string; text: string }>
): ClientCanaryScanResult;
