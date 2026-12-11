import { http, HttpResponse } from "msw";
import { server } from "./server";

// Test-only Cloudflare Access issuer: an RS256 key generated per run, served
// from the team's certs endpoint via MSW, matching test/wrangler.jsonc vars.
export const ACCESS_TEAM_DOMAIN = "agent-think-test.cloudflareaccess.com";
export const ACCESS_AUD = "agent-think-test-aud";
const ISSUER = `https://${ACCESS_TEAM_DOMAIN}`;
const KID = "agent-think-test-kid";

const keyPair = (await crypto.subtle.generateKey(
  {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256"
  },
  true,
  ["sign", "verify"]
)) as CryptoKeyPair;
const publicJwk = (await crypto.subtle.exportKey(
  "jwk",
  keyPair.publicKey
)) as JsonWebKey;

export function serveAccessCerts(): void {
  server.use(
    http.get(`${ISSUER}/cdn-cgi/access/certs`, () =>
      HttpResponse.json({ keys: [{ ...publicJwk, kid: KID, alg: "RS256" }] })
    )
  );
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

const encodeJson = (value: unknown) =>
  base64Url(new TextEncoder().encode(JSON.stringify(value)));

export async function mintAccessJwt(
  overrides: Record<string, unknown> = {}
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const header = encodeJson({ alg: "RS256", kid: KID, typ: "JWT" });
  const payload = encodeJson({
    iss: ISSUER,
    aud: [ACCESS_AUD],
    email: "viewer@example.com",
    iat: now,
    nbf: now,
    exp: now + 300,
    ...overrides
  });
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    keyPair.privateKey,
    new TextEncoder().encode(`${header}.${payload}`)
  );
  return `${header}.${payload}.${base64Url(new Uint8Array(signature))}`;
}
