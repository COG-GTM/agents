/**
 * Worker-side verification of the Cloudflare Access assertion.
 *
 * The browser surface (`/agents/*`, `/api/*`) must not rely on the Access edge
 * policy alone: anything that reaches the origin directly, or a policy that is
 * misconfigured, would otherwise land on the Durable Objects unauthenticated.
 * Every such request must carry an Access JWT (`Cf-Access-Jwt-Assertion`
 * header, or the `CF_Authorization` cookie) that this worker verifies itself:
 * RS256 signature against the team's published certs, plus `aud`, `iss`,
 * `exp`, and `nbf`.
 *
 * Configuration (Worker vars): `ACCESS_TEAM_DOMAIN` (e.g.
 * `myteam.cloudflareaccess.com`) and `ACCESS_AUD` (the Access application
 * AUD tag). Missing configuration fails CLOSED. `LOCAL_DEV=1` (the e2e
 * harness, never set in production) skips verification, like `/dev/*`.
 */

export interface AccessEnv {
  ACCESS_TEAM_DOMAIN?: string;
  ACCESS_AUD?: string;
  LOCAL_DEV?: string;
}

export type AccessResult =
  | { ok: true; email?: string }
  | { ok: false; status: 401 | 403 | 503; error: string };

interface AccessJwk extends JsonWebKey {
  kid?: string;
}

const JWKS_TTL_MS = 10 * 60 * 1000;
const JWKS_REFRESH_FLOOR_MS = 30 * 1000;
const CLOCK_SKEW_S = 60;

// One shared (possibly in-flight) fetch per issuer: concurrent unknown-kid
// requests reuse it, and a failed fetch is retried only after the floor.
const jwksCache = new Map<
  string,
  { keys: Promise<AccessJwk[]>; fetchedAt: number }
>();

async function fetchJwks(issuer: string): Promise<AccessJwk[]> {
  const res = await fetch(`${issuer}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error(`Access certs fetch failed: ${res.status}`);
  const body = (await res.json()) as { keys?: AccessJwk[] };
  return Array.isArray(body.keys) ? body.keys : [];
}

function loadJwks(issuer: string, force: boolean): Promise<AccessJwk[]> {
  const cached = jwksCache.get(issuer);
  const age = cached ? Date.now() - cached.fetchedAt : Infinity;
  if (cached && age < (force ? JWKS_REFRESH_FLOOR_MS : JWKS_TTL_MS)) {
    return cached.keys;
  }
  const entry = { keys: fetchJwks(issuer), fetchedAt: Date.now() };
  jwksCache.set(issuer, entry);
  entry.keys.catch(() => {
    entry.fetchedAt = Date.now() - JWKS_TTL_MS + JWKS_REFRESH_FLOOR_MS;
  });
  return entry.keys;
}

function base64UrlDecode(input: string): Uint8Array<ArrayBuffer> {
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

function decodeJson(segment: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(
      new TextDecoder().decode(base64UrlDecode(segment))
    );
    return value && typeof value === "object"
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function readAssertion(request: Request): string | null {
  const header = request.headers.get("cf-access-jwt-assertion");
  if (header) return header;
  const cookie = request.headers.get("cookie") ?? "";
  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === "CF_Authorization" && rest.length > 0) return rest.join("=");
  }
  return null;
}

export async function verifyAccessRequest(
  request: Request,
  env: AccessEnv
): Promise<AccessResult> {
  if (env.LOCAL_DEV === "1") return { ok: true };

  const team = env.ACCESS_TEAM_DOMAIN?.replace(/^https?:\/\//, "").replace(
    /\/+$/,
    ""
  );
  const audience = env.ACCESS_AUD;
  if (!team || !audience) {
    return { ok: false, status: 503, error: "access not configured" };
  }

  const token = readAssertion(request);
  if (!token)
    return { ok: false, status: 401, error: "authentication required" };

  const denied: AccessResult = {
    ok: false,
    status: 403,
    error: "invalid access assertion"
  };
  const parts = token.split(".");
  if (parts.length !== 3) return denied;
  const [headerSeg, payloadSeg, signatureSeg] = parts;
  const header = decodeJson(headerSeg);
  const payload = decodeJson(payloadSeg);
  if (!header || !payload || header.alg !== "RS256") return denied;

  const issuer = `https://${team}`;
  let jwk: AccessJwk | undefined;
  try {
    jwk = (await loadJwks(issuer, false)).find((k) => k.kid === header.kid);
    jwk ??= (await loadJwks(issuer, true)).find((k) => k.kid === header.kid);
  } catch {
    return { ok: false, status: 503, error: "access certs unavailable" };
  }
  if (!jwk) return denied;

  let valid = false;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      base64UrlDecode(signatureSeg),
      new TextEncoder().encode(`${headerSeg}.${payloadSeg}`)
    );
  } catch {
    valid = false;
  }
  if (!valid) return denied;

  const now = Math.floor(Date.now() / 1000);
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (
    payload.iss !== issuer ||
    !aud.includes(audience) ||
    typeof payload.exp !== "number" ||
    payload.exp + CLOCK_SKEW_S < now ||
    (typeof payload.nbf === "number" && payload.nbf - CLOCK_SKEW_S > now)
  ) {
    return denied;
  }

  return {
    ok: true,
    email: typeof payload.email === "string" ? payload.email : undefined
  };
}
