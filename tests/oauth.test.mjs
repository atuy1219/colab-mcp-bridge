import test from "node:test";
import assert from "node:assert/strict";
import { base64UrlEncode, computePkceS256 } from "../src/crypto.mjs";
import { handleRequest } from "../src/worker.mjs";

const BASE_ENV = {
  GOOGLE_CLIENT_ID: "google-client-id.apps.googleusercontent.com",
  GOOGLE_CLIENT_SECRET: "google-client-secret",
  TOKEN_ENCRYPTION_KEY: "0123456789abcdef".repeat(4),
  ALLOWED_EMAILS: "atuy@example.com",
};

function makeFakeIdToken(email) {
  const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: "RS256" })));
  const payload = base64UrlEncode(
    new TextEncoder().encode(JSON.stringify({ email, email_verified: true })),
  );
  return `${header}.${payload}.sig`;
}

test("discovery metadata serves both protected-resource and authorization-server endpoints", async () => {
  const res1 = await handleRequest(
    new Request("https://bridge.example.workers.dev/.well-known/oauth-protected-resource/mcp"),
    BASE_ENV,
  );
  assert.equal(res1.status, 200);
  const prm = await res1.json();
  assert.equal(prm.resource, "https://bridge.example.workers.dev/mcp");
  assert.deepEqual(prm.authorization_servers, ["https://bridge.example.workers.dev"]);

  const res2 = await handleRequest(
    new Request("https://bridge.example.workers.dev/.well-known/oauth-authorization-server"),
    BASE_ENV,
  );
  assert.equal(res2.status, 200);
  const asm = await res2.json();
  assert.equal(asm.issuer, "https://bridge.example.workers.dev");
  assert.equal(asm.registration_endpoint, "https://bridge.example.workers.dev/register");
  assert.equal(asm.authorization_response_iss_parameter_supported, true);
});

test("full OAuth 2.1 DCR + PKCE + Google callback + refresh flow", async () => {
  const redirectUri = "https://abc123.googleusercontent.com/oauth/callback";
  const regRes = await handleRequest(
    new Request("https://bridge.example.workers.dev/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Gemini Web",
        redirect_uris: [redirectUri],
        token_endpoint_auth_method: "none",
      }),
    }),
    BASE_ENV,
  );
  assert.equal(regRes.status, 201);
  const reg = await regRes.json();
  assert.ok(reg.client_id.startsWith("dcr_"));

  const codeVerifier = "verifier-secret-string-for-pkce-test-1234567890";
  const codeChallenge = await computePkceS256(codeVerifier);

  const authUrl = new URL("https://bridge.example.workers.dev/authorize");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", reg.client_id);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("state", "gemini-state-xyz");
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const authRes = await handleRequest(new Request(authUrl.toString()), BASE_ENV);
  assert.equal(authRes.status, 302);
  const googleRedirect = new URL(authRes.headers.get("Location"));
  assert.equal(googleRedirect.origin, "https://accounts.google.com");
  assert.equal(googleRedirect.searchParams.get("client_id"), BASE_ENV.GOOGLE_CLIENT_ID);
  assert.ok(
    googleRedirect.searchParams
      .get("scope")
      .includes("https://www.googleapis.com/auth/colaboratory"),
  );
  const sealedState = googleRedirect.searchParams.get("state");
  assert.ok(sealedState);

  const mockFetch = async (url, init) => {
    if (String(url) === "https://oauth2.googleapis.com/token") {
      const params = new URLSearchParams(init.body);
      if (params.get("grant_type") === "authorization_code") {
        return new Response(
          JSON.stringify({
            access_token: "ya29.google-access-1",
            refresh_token: "1//google-refresh-1",
            expires_in: 3600,
            id_token: makeFakeIdToken("atuy@example.com"),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (params.get("grant_type") === "refresh_token") {
        assert.equal(params.get("refresh_token"), "1//google-refresh-1");
        return new Response(
          JSON.stringify({
            access_token: "ya29.google-access-2",
            expires_in: 3600,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  const cbUrl = new URL("https://bridge.example.workers.dev/oauth/callback");
  cbUrl.searchParams.set("code", "google-auth-code");
  cbUrl.searchParams.set("state", sealedState);
  const cbRes = await handleRequest(new Request(cbUrl.toString()), BASE_ENV, {
    fetchImpl: mockFetch,
  });
  assert.equal(cbRes.status, 302);
  const clientRedirect = new URL(cbRes.headers.get("Location"));
  assert.equal(clientRedirect.origin, "https://abc123.googleusercontent.com");
  assert.equal(clientRedirect.searchParams.get("state"), "gemini-state-xyz");
  assert.equal(clientRedirect.searchParams.get("iss"), "https://bridge.example.workers.dev");
  const proxyCode = clientRedirect.searchParams.get("code");
  assert.ok(proxyCode);

  const tokenRes = await handleRequest(
    new Request("https://bridge.example.workers.dev/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: reg.client_id,
        code: proxyCode,
        redirect_uri: redirectUri,
        code_verifier: codeVerifier,
      }).toString(),
    }),
    BASE_ENV,
    { fetchImpl: mockFetch },
  );
  assert.equal(tokenRes.status, 200);
  const tokens = await tokenRes.json();
  assert.equal(tokens.token_type, "Bearer");
  assert.ok(tokens.access_token);
  assert.ok(tokens.refresh_token);

  const refreshRes = await handleRequest(
    new Request("https://bridge.example.workers.dev/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: reg.client_id,
        refresh_token: tokens.refresh_token,
      }).toString(),
    }),
    BASE_ENV,
    { fetchImpl: mockFetch },
  );
  assert.equal(refreshRes.status, 200);
  const refreshed = await refreshRes.json();
  assert.ok(refreshed.access_token);
  assert.ok(refreshed.refresh_token);
});

test("rejects unauthorized redirect URI and non-allowlisted email", async () => {
  const badReg = await handleRequest(
    new Request("https://bridge.example.workers.dev/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        redirect_uris: ["https://evil.example.com/callback"],
      }),
    }),
    BASE_ENV,
  );
  assert.equal(badReg.status, 400);

  const envWithStatic = {
    ...BASE_ENV,
    MCP_CLIENT_ID: "static-client",
    MCP_CLIENT_SECRET: "static-secret",
  };
  const authUrl = new URL("https://bridge.example.workers.dev/authorize");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", "static-client");
  authUrl.searchParams.set("redirect_uri", "https://gemini.google.com/callback");
  authUrl.searchParams.set("state", "st1");

  const authRes = await handleRequest(new Request(authUrl.toString()), envWithStatic);
  const sealedState = new URL(authRes.headers.get("Location")).searchParams.get("state");

  const cbRes = await handleRequest(
    new Request(
      `https://bridge.example.workers.dev/oauth/callback?code=gc&state=${encodeURIComponent(sealedState)}`,
    ),
    envWithStatic,
    {
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            access_token: "ya29.other",
            expires_in: 3600,
            id_token: makeFakeIdToken("intruder@example.com"),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    },
  );
  assert.equal(cbRes.status, 302);
  const loc = new URL(cbRes.headers.get("Location"));
  assert.equal(loc.searchParams.get("error"), "access_denied");
});
