/**
 * Cloudflare Access verification for agent-think's browser-facing surface.
 *
 * The worker used to do no authentication of its own: `/agents/*` (the agents
 * WebSocket transport into the ThinkAgent DO) and `/api/*` were reachable by
 * anything that could complete a handshake, with the externally configured
 * Access edge policy as the only gate. This module makes the worker verify the
 * Access assertion itself — signature, `aud`, issuer, and expiry — so a
 * misconfigured, disabled, or bypassed edge policy no longer exposes the DO.
 *
 * Configuration (Worker vars, not secrets — both required in production):
 *   ACCESS_TEAM_DOMAIN  e.g. "example.cloudflareaccess.com"
 *   ACCESS_AUD          the Access application's Application Audience tag
 *   ACCESS_OPERATORS    optional comma-separated email allowlist; when set,
 *                       only these identities may drive runs (continuations)
 *
 * Missing configuration fails CLOSED: the browser surface answers 503 rather
 * than serving an unauthenticated DO.
 */

/** Verified claims we keep from an Access assertion. */
export interface AccessIdentity {
  email?: string;
  sub?: string;
}

export interface AccessConfig {
  teamDomain: string;
  aud: string;
  /** Lowercased operator emails; empty means "any verified identity". */
  operators: string[];
}

export type AccessResult =
  | { ok: true; identity: AccessIdentity }
  | { ok: false; status: number; reason: string };

interface AccessEnvVars {
  ACCESS_TEAM_DOMAIN?: string;
  ACCESS_AUD?: string;
  ACCESS_OPERATORS?: string;
  LOCAL_DEV?: string;
}

const JWT_HEADER_NAME = "cf-access-jwt-assertion";
const JWT_COOKIE_NAME = "CF_Authorization";
/** Access rotates signing keys; re-fetch the JWKS at most this often. */
const JWKS_TTL_MS = 15 * 60 * 1000;
/** Tolerance for clock skew between Access and the Workers runtime. */
const CLOCK_SKEW_SECONDS = 60;

interface CachedJwks {
  keys: Map<string, CryptoKey>;
  fetchedAt: number;
}

/** Per-team-domain JWKS cache, scoped to the isolate. */
const jwksCache = new Map<string, CachedJwks>();

/** Reads the Access configuration, or null when it is not configured. */
export function accessConfig(env: unknown): AccessConfig | null {
  const vars = env as AccessEnvVars;
  const teamDomain = vars.ACCESS_TEAM_DOMAIN?.trim().replace(/^https?:\/\//, "");
  const aud = vars.ACCESS_AUD?.trim();
  if (!teamDomain || !aud) return null;
  const operators = (vars.ACCESS_OPERATORS ?? "")
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => entry.length > 0);
  return { teamDomain, aud, operators };
}

/** True for the local e2e harness, which runs without an Access edge. */
export function isLocalDev(env: unknown): boolean {
  return (env as AccessEnvVars).LOCAL_DEV === "1";
}

/**
 * Verify the Access assertion on a request to the browser-facing surface.
 *
 * `requireOperator` additionally enforces the ACCESS_OPERATORS allowlist; use
 * it for anything that starts or steers a run, not for read-only views.
 */
export async function authorizeAccessRequest(
  request: Request,
  env: unknown,
  options: { requireOperator?: boolean } = {}
): Promise<AccessResult> {
  if (isLocalDev(env)) return { ok: true, identity: {} };

  const config = accessConfig(env);
  if (!config) {
    return {
      ok: false,
      status: 503,
      reason: "access authentication is not configured"
    };
  }

  const token = readAssertion(request);
  if (!token) {
    return { ok: false, status: 401, reason: "missing Access assertion" };
  }

  const verified = await verifyAccessAssertion(token, config);
  if (!verified.ok) return verified;

  if (options.requireOperator && config.operators.length > 0) {
    const email = verified.identity.email?.toLowerCase();
    if (!email || !config.operators.includes(email)) {
      return { ok: false, status: 403, reason: "identity is not an operator" };
    }
  }
  return verified;
}

/** JSON error response for a rejected request. Never echoes the assertion. */
export function accessDeniedResponse(result: {
  status: number;
  reason: string;
}): Response {
  return Response.json({ error: result.reason }, { status: result.status });
}

function readAssertion(request: Request): string | null {
  const header = request.headers.get(JWT_HEADER_NAME);
  if (header) return header.trim();
  const cookie = request.headers.get("cookie");
  if (!cookie) return null;
  for (const pair of cookie.split(";")) {
    const separator = pair.indexOf("=");
    if (separator === -1) continue;
    if (pair.slice(0, separator).trim() !== JWT_COOKIE_NAME) continue;
    const value = pair.slice(separator + 1).trim();
    return value.length > 0 ? value : null;
  }
  return null;
}

/**
 * Full server-side verification of an Access JWT: RS256 signature against the
 * team's published JWKS, plus issuer / audience / expiry claims.
 */
export async function verifyAccessAssertion(
  token: string,
  config: AccessConfig,
  now: number = Date.now()
): Promise<AccessResult> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, status: 403, reason: "malformed Access assertion" };
  }
  const [rawHeader, rawPayload, rawSignature] = parts;

  let header: { alg?: string; kid?: string };
  let payload: {
    aud?: unknown;
    iss?: unknown;
    exp?: unknown;
    nbf?: unknown;
    email?: unknown;
    sub?: unknown;
  };
  try {
    header = JSON.parse(decodeUtf8(rawHeader));
    payload = JSON.parse(decodeUtf8(rawPayload));
  } catch {
    return { ok: false, status: 403, reason: "malformed Access assertion" };
  }

  if (header.alg !== "RS256" || !header.kid) {
    return {
      ok: false,
      status: 403,
      reason: "unsupported Access assertion algorithm"
    };
  }

  const key = await resolveSigningKey(config.teamDomain, header.kid);
  if (!key) {
    return { ok: false, status: 403, reason: "unknown Access signing key" };
  }

  const verified = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    base64UrlToBytes(rawSignature),
    new TextEncoder().encode(`${rawHeader}.${rawPayload}`)
  );
  if (!verified) {
    return { ok: false, status: 403, reason: "invalid Access assertion" };
  }

  const audiences = Array.isArray(payload.aud)
    ? payload.aud.filter((entry): entry is string => typeof entry === "string")
    : typeof payload.aud === "string"
      ? [payload.aud]
      : [];
  if (!audiences.includes(config.aud)) {
    return {
      ok: false,
      status: 403,
      reason: "Access assertion audience mismatch"
    };
  }

  if (payload.iss !== `https://${config.teamDomain}`) {
    return { ok: false, status: 403, reason: "Access assertion issuer mismatch" };
  }

  const nowSeconds = Math.floor(now / 1000);
  if (
    typeof payload.exp !== "number" ||
    payload.exp + CLOCK_SKEW_SECONDS < nowSeconds
  ) {
    return { ok: false, status: 403, reason: "expired Access assertion" };
  }
  if (
    typeof payload.nbf === "number" &&
    payload.nbf - CLOCK_SKEW_SECONDS > nowSeconds
  ) {
    return { ok: false, status: 403, reason: "Access assertion not yet valid" };
  }

  return {
    ok: true,
    identity: {
      email: typeof payload.email === "string" ? payload.email : undefined,
      sub: typeof payload.sub === "string" ? payload.sub : undefined
    }
  };
}

async function resolveSigningKey(
  teamDomain: string,
  kid: string
): Promise<CryptoKey | null> {
  const cached = jwksCache.get(teamDomain);
  if (cached && Date.now() - cached.fetchedAt < JWKS_TTL_MS) {
    const key = cached.keys.get(kid);
    if (key) return key;
  }
  const refreshed = await fetchSigningKeys(teamDomain);
  if (!refreshed) return cached?.keys.get(kid) ?? null;
  jwksCache.set(teamDomain, refreshed);
  return refreshed.keys.get(kid) ?? null;
}

async function fetchSigningKeys(
  teamDomain: string
): Promise<CachedJwks | null> {
  let body: { keys?: Array<JsonWebKey & { kid?: string }> };
  try {
    const res = await fetch(`https://${teamDomain}/cdn-cgi/access/certs`);
    if (!res.ok) return null;
    body = await res.json();
  } catch {
    return null;
  }
  const keys = new Map<string, CryptoKey>();
  for (const jwk of body.keys ?? []) {
    if (!jwk.kid) continue;
    try {
      keys.set(
        jwk.kid,
        await crypto.subtle.importKey(
          "jwk",
          { ...jwk, alg: "RS256", ext: true },
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"]
        )
      );
    } catch {
      // A key we can't import is a key we can't trust; skip it.
    }
  }
  if (keys.size === 0) return null;
  return { keys, fetchedAt: Date.now() };
}

function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded.padEnd(Math.ceil(padded.length / 4) * 4, "="));
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function decodeUtf8(value: string): string {
  return new TextDecoder().decode(base64UrlToBytes(value));
}
