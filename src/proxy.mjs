import { unsealToken } from "./crypto.mjs";
import { isEmailAllowed, refreshGoogleAccessToken } from "./google-oauth.mjs";
import { buildWwwAuthenticate, jsonResponse } from "./oauth.mjs";

export const DEFAULT_UPSTREAM_MCP_URL = "https://colaboratory.googleapis.com/mcp";
const REFRESH_LEEWAY_SEC = 60;

function extractBearerToken(request) {
  const header = request.headers.get("Authorization");
  if (!header) {
    return null;
  }
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? match[1].trim() : null;
}

function unauthorized(origin, detail = "Authentication required") {
  return jsonResponse(
    {
      jsonrpc: "2.0",
      error: {
        code: -32001,
        message: detail,
      },
      id: null,
    },
    401,
    {
      "WWW-Authenticate": buildWwwAuthenticate(origin),
    },
  );
}

async function resolveUpstreamToken(tokenPayload, env, fetchImpl, forceRefresh = false) {
  const now = Math.floor(Date.now() / 1000);
  const needsRefresh =
    forceRefresh || (typeof tokenPayload.ge === "number" && tokenPayload.ge - REFRESH_LEEWAY_SEC <= now);

  if (!needsRefresh && tokenPayload.ga) {
    return tokenPayload.ga;
  }
  if (!tokenPayload.gr) {
    return null;
  }
  try {
    const refreshed = await refreshGoogleAccessToken({
      refreshToken: tokenPayload.gr,
      clientId: env.GOOGLE_CLIENT_ID,
      clientSecret: env.GOOGLE_CLIENT_SECRET,
      fetchImpl,
    });
    return refreshed.access_token;
  } catch {
    return null;
  }
}

function buildUpstreamHeaders(request, googleAccessToken, env) {
  const headers = new Headers();
  headers.set("Authorization", `Bearer ${googleAccessToken}`);
  headers.set("Content-Type", request.headers.get("Content-Type") || "application/json");
  headers.set("Accept", request.headers.get("Accept") || "application/json, text/event-stream");

  const protocolVersion = request.headers.get("MCP-Protocol-Version");
  if (protocolVersion) {
    headers.set("MCP-Protocol-Version", protocolVersion);
  }
  const sessionId = request.headers.get("Mcp-Session-Id");
  if (sessionId) {
    headers.set("Mcp-Session-Id", sessionId);
  }
  if (env.GOOGLE_CLOUD_PROJECT && env.GOOGLE_CLOUD_PROJECT.trim()) {
    headers.set("x-goog-user-project", env.GOOGLE_CLOUD_PROJECT.trim());
  }
  return headers;
}

function buildClientResponse(upstreamResponse) {
  const headers = new Headers();
  const passthroughHeaders = ["content-type", "mcp-session-id", "mcp-protocol-version", "cache-control"];
  for (const name of passthroughHeaders) {
    const val = upstreamResponse.headers.get(name);
    if (val) {
      headers.set(name, val);
    }
  }
  if (!headers.has("cache-control")) {
    headers.set("cache-control", "no-store");
  }
  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    headers,
  });
}

export async function handleMcpProxy(request, env, origin, { fetchImpl = fetch } = {}) {
  const bearer = extractBearerToken(request);
  if (!bearer) {
    return unauthorized(origin, "Missing Bearer token");
  }

  const tokenPayload = await unsealToken(bearer, env.TOKEN_ENCRYPTION_KEY, "access-token");
  if (!tokenPayload || tokenPayload.t !== "at") {
    return unauthorized(origin, "Invalid or expired Bearer token");
  }
  if (!isEmailAllowed(tokenPayload.em, env.ALLOWED_EMAILS)) {
    return jsonResponse({ error: "access_denied", error_description: "Account is not allowed" }, 403);
  }

  if (request.method === "GET") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { Allow: "POST, DELETE, OPTIONS" },
    });
  }
  if (request.method === "DELETE") {
    return new Response(null, { status: 204 });
  }
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { Allow: "POST, DELETE, OPTIONS" },
    });
  }

  const googleAccessToken = await resolveUpstreamToken(tokenPayload, env, fetchImpl, false);
  if (!googleAccessToken) {
    return unauthorized(origin, "Upstream Google token expired; please re-authenticate");
  }

  const upstreamUrl = env.UPSTREAM_MCP_URL || DEFAULT_UPSTREAM_MCP_URL;
  const rawBody = await request.arrayBuffer();

  let upstreamResponse = await fetchImpl(upstreamUrl, {
    method: "POST",
    headers: buildUpstreamHeaders(request, googleAccessToken, env),
    body: rawBody,
  });

  if (upstreamResponse.status === 401 && tokenPayload.gr) {
    const refreshedToken = await resolveUpstreamToken(tokenPayload, env, fetchImpl, true);
    if (refreshedToken) {
      upstreamResponse = await fetchImpl(upstreamUrl, {
        method: "POST",
        headers: buildUpstreamHeaders(request, refreshedToken, env),
        body: rawBody,
      });
    }
  }

  if (upstreamResponse.status === 401) {
    return unauthorized(origin, "Upstream Google Colab MCP rejected credentials");
  }

  return buildClientResponse(upstreamResponse);
}
