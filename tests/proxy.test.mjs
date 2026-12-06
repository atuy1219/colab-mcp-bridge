import test from "node:test";
import assert from "node:assert/strict";
import { sealToken } from "../src/crypto.mjs";
import { handleRequest } from "../src/worker.mjs";

const BASE_ENV = {
  GOOGLE_CLIENT_ID: "google-client-id.apps.googleusercontent.com",
  GOOGLE_CLIENT_SECRET: "google-client-secret",
  TOKEN_ENCRYPTION_KEY: "fedcba9876543210".repeat(4),
  GOOGLE_CLOUD_PROJECT: "my-colab-project",
};

test("unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate header", async () => {
  const res = await handleRequest(
    new Request("https://bridge.example.workers.dev/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    }),
    BASE_ENV,
  );
  assert.equal(res.status, 401);
  assert.equal(
    res.headers.get("WWW-Authenticate"),
    'Bearer resource_metadata="https://bridge.example.workers.dev/.well-known/oauth-protected-resource/mcp", scope="colab"',
  );
});

test("authenticated /mcp proxies JSON-RPC to colaboratory.googleapis.com/mcp with Google token and project header", async () => {
  const now = Math.floor(Date.now() / 1000);
  const accessToken = await sealToken(
    {
      t: "at",
      cid: "dcr_test",
      ga: "ya29.live-google-token",
      gr: "1//refresh-token",
      ge: now + 1800,
      em: "atuy@example.com",
      exp: now + 3600,
    },
    BASE_ENV.TOKEN_ENCRYPTION_KEY,
    "access-token",
  );

  let seenAuth = null;
  let seenProject = null;
  const mockFetch = async (url, init) => {
    assert.equal(String(url), "https://colaboratory.googleapis.com/mcp");
    seenAuth = init.headers.get("Authorization");
    seenProject = init.headers.get("x-goog-user-project");
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [] } }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const res = await handleRequest(
    new Request("https://bridge.example.workers.dev/mcp", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    }),
    BASE_ENV,
    { fetchImpl: mockFetch },
  );

  assert.equal(res.status, 200);
  assert.equal(seenAuth, "Bearer ya29.live-google-token");
  assert.equal(seenProject, "my-colab-project");
  const json = await res.json();
  assert.deepEqual(json.result.tools, []);
});

test("transparently refreshes expired Google token before calling upstream Colab MCP", async () => {
  const now = Math.floor(Date.now() / 1000);
  const accessToken = await sealToken(
    {
      t: "at",
      cid: "dcr_test",
      ga: "ya29.expired-google-token",
      gr: "1//valid-refresh",
      ge: now - 10,
      em: "atuy@example.com",
      exp: now + 3600,
    },
    BASE_ENV.TOKEN_ENCRYPTION_KEY,
    "access-token",
  );

  let refreshedCalled = false;
  let upstreamAuth = null;
  const mockFetch = async (url, init) => {
    if (String(url) === "https://oauth2.googleapis.com/token") {
      refreshedCalled = true;
      return new Response(JSON.stringify({ access_token: "ya29.fresh-token", expires_in: 3600 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (String(url) === "https://colaboratory.googleapis.com/mcp") {
      upstreamAuth = init.headers.get("Authorization");
      return new Response("data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n", {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  const res = await handleRequest(
    new Request("https://bridge.example.workers.dev/mcp", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_subscription", arguments: {} } }),
    }),
    BASE_ENV,
    { fetchImpl: mockFetch },
  );

  assert.equal(refreshedCalled, true);
  assert.equal(upstreamAuth, "Bearer ya29.fresh-token");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Content-Type"), "text/event-stream");
});
