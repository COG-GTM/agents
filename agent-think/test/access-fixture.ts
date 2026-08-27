import { http, HttpResponse } from "msw";

// The Access team domain / audience the test wrangler config points at. Nothing
// resolves it: the JWKS fetch is served by MSW (see server.ts tripwire).
export const TEST_TEAM_DOMAIN = "agent-think.cloudflareaccess.test";
export const TEST_ACCESS_AUD = "test-access-aud";

const KEY_ID = "test-key";

let keyPair: CryptoKeyPair | null = null;

async function keys(): Promise<CryptoKeyPair> {
  if (!keyPair) {
    keyPair = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256"
      },
      true,
      ["sign", "verify"]
    )) as CryptoKeyPair;
  }
  return keyPair;
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function encodeSegment(value: unknown): string {
  return base64Url(new TextEncoder().encode(JSON.stringify(value)));
}

/** An MSW handler serving the test signing key as the team's JWKS. */
export async function accessJwksHandler() {
  const { publicKey } = await keys();
  const jwk = await crypto.subtle.exportKey("jwk", publicKey);
  return http.get(
    `https://${TEST_TEAM_DOMAIN}/cdn-cgi/access/certs`,
    () =>
      HttpResponse.json({
        keys: [{ ...jwk, kid: KEY_ID, alg: "RS256", use: "sig" }]
      })
  );
}

/** Mint an Access assertion signed by the test key. */
export async function mintAccessToken(
  claims: {
    aud?: string;
    iss?: string;
    exp?: number;
    email?: string;
    kid?: string;
  } = {}
): Promise<string> {
  const { privateKey } = await keys();
  const header = { alg: "RS256", kid: claims.kid ?? KEY_ID, typ: "JWT" };
  const payload = {
    aud: [claims.aud ?? TEST_ACCESS_AUD],
    iss: claims.iss ?? `https://${TEST_TEAM_DOMAIN}`,
    exp: claims.exp ?? Math.floor(Date.now() / 1000) + 600,
    iat: Math.floor(Date.now() / 1000),
    sub: "test-subject",
    email: claims.email ?? "operator@example.test"
  };
  const signingInput = `${encodeSegment(header)}.${encodeSegment(payload)}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${base64Url(new Uint8Array(signature))}`;
}
