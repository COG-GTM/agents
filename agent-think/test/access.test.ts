import { beforeEach, describe, expect, it } from "vitest";
import {
  accessConfig,
  authorizeAccessRequest,
  verifyAccessAssertion
} from "../src/access";
import {
  accessJwksHandler,
  mintAccessToken,
  TEST_ACCESS_AUD,
  TEST_TEAM_DOMAIN
} from "./access-fixture";
import { server } from "./server";

const env = {
  ACCESS_TEAM_DOMAIN: TEST_TEAM_DOMAIN,
  ACCESS_AUD: TEST_ACCESS_AUD
};

const config = {
  teamDomain: TEST_TEAM_DOMAIN,
  aud: TEST_ACCESS_AUD,
  operators: []
};

function request(headers: Record<string, string> = {}): Request {
  return new Request("https://agent-think.test/agents/think-agent/x", {
    headers
  });
}

describe("Access assertion verification", () => {
  beforeEach(async () => {
    server.use(await accessJwksHandler());
  });

  it("accepts a correctly signed assertion from the header", async () => {
    const token = await mintAccessToken();
    const result = await authorizeAccessRequest(
      request({ "cf-access-jwt-assertion": token }),
      env
    );
    expect(result.ok).toBe(true);
  });

  it("accepts the assertion from the CF_Authorization cookie", async () => {
    const token = await mintAccessToken();
    const result = await authorizeAccessRequest(
      request({ cookie: `other=1; CF_Authorization=${token}` }),
      env
    );
    expect(result.ok).toBe(true);
  });

  it("rejects a request with no assertion", async () => {
    const result = await authorizeAccessRequest(request(), env);
    expect(result).toMatchObject({ ok: false, status: 401 });
  });

  it("rejects an assertion signed by an unknown key", async () => {
    const token = await mintAccessToken({ kid: "not-the-test-key" });
    const result = await authorizeAccessRequest(
      request({ "cf-access-jwt-assertion": token }),
      env
    );
    expect(result).toMatchObject({ ok: false, status: 403 });
  });

  it("rejects a tampered payload (signature check is real)", async () => {
    const token = await mintAccessToken();
    const [header, , signature] = token.split(".");
    const forged = btoa(
      JSON.stringify({
        aud: [TEST_ACCESS_AUD],
        iss: `https://${TEST_TEAM_DOMAIN}`,
        exp: Math.floor(Date.now() / 1000) + 600,
        email: "attacker@example.test"
      })
    )
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const result = await verifyAccessAssertion(
      `${header}.${forged}.${signature}`,
      config
    );
    expect(result).toMatchObject({ ok: false, status: 403 });
  });

  it("rejects a wrong audience, a wrong issuer, and an expired assertion", async () => {
    await expect(
      verifyAccessAssertion(
        await mintAccessToken({ aud: "some-other-app" }),
        config
      )
    ).resolves.toMatchObject({ ok: false });
    await expect(
      verifyAccessAssertion(
        await mintAccessToken({ iss: "https://evil.cloudflareaccess.test" }),
        config
      )
    ).resolves.toMatchObject({ ok: false });
    await expect(
      verifyAccessAssertion(
        await mintAccessToken({
          exp: Math.floor(Date.now() / 1000) - 3600
        }),
        config
      )
    ).resolves.toMatchObject({ ok: false });
  });

  it("fails closed when Access is not configured", async () => {
    const token = await mintAccessToken();
    const result = await authorizeAccessRequest(
      request({ "cf-access-jwt-assertion": token }),
      {}
    );
    expect(result).toMatchObject({ ok: false, status: 503 });
    expect(accessConfig({})).toBeNull();
  });

  it("enforces the operator allowlist for run-driving requests", async () => {
    const operatorEnv = {
      ...env,
      ACCESS_OPERATORS: "operator@example.test, other@example.test"
    };
    const allowed = await authorizeAccessRequest(
      request({
        "cf-access-jwt-assertion": await mintAccessToken({
          email: "operator@example.test"
        })
      }),
      operatorEnv,
      { requireOperator: true }
    );
    expect(allowed.ok).toBe(true);

    const denied = await authorizeAccessRequest(
      request({
        "cf-access-jwt-assertion": await mintAccessToken({
          email: "viewer@example.test"
        })
      }),
      operatorEnv,
      { requireOperator: true }
    );
    expect(denied).toMatchObject({ ok: false, status: 403 });
  });
});
