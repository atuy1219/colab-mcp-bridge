import {
  getAuthorizationServerMetadata,
  getProtectedResourceMetadata,
  handleAuthorize,
  handleGoogleCallback,
  handleRegister,
  handleToken,
  jsonResponse,
} from "./oauth.mjs";
import { handleMcpProxy } from "./proxy.mjs";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id",
  "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id, MCP-Protocol-Version",
};

function withCors(response) {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function validateConfig(env) {
  const missing = [];
  if (!env.GOOGLE_CLIENT_ID) missing.push("GOOGLE_CLIENT_ID");
  if (!env.GOOGLE_CLIENT_SECRET) missing.push("GOOGLE_CLIENT_SECRET");
  if (!env.TOKEN_ENCRYPTION_KEY) missing.push("TOKEN_ENCRYPTION_KEY");
  return missing;
}

export async function handleRequest(request, env, options = {}) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const origin = `${url.protocol}//${url.host}`;
  const path = url.pathname;

  if (path === "/" || path === "/health") {
    const missing = validateConfig(env);
    return withCors(
      jsonResponse({
        name: "colab-mcp-bridge",
        status: missing.length === 0 ? "ok" : "misconfigured",
        mcp_endpoint: `${origin}/mcp`,
        ...(missing.length > 0 ? { missing_env: missing } : {}),
      }),
    );
  }

  if (
    path === "/.well-known/oauth-protected-resource" ||
    path === "/.well-known/oauth-protected-resource/mcp"
  ) {
    return withCors(jsonResponse(getProtectedResourceMetadata(origin)));
  }

  if (
    path === "/.well-known/oauth-authorization-server" ||
    path === "/.well-known/openid-configuration"
  ) {
    return withCors(jsonResponse(getAuthorizationServerMetadata(origin)));
  }

  const missing = validateConfig(env);
  if (missing.length > 0) {
    return withCors(
      jsonResponse(
        {
          error: "server_error",
          error_description: `Missing required environment variables: ${missing.join(", ")}`,
        },
        500,
      ),
    );
  }

  let response;
  if (path === "/register") {
    response = await handleRegister(request, env);
  } else if (path === "/authorize") {
    response = await handleAuthorize(request, env, origin);
  } else if (path === "/oauth/callback") {
    response = await handleGoogleCallback(request, env, origin, options);
  } else if (path === "/token") {
    response = await handleToken(request, env, options);
  } else if (path === "/mcp") {
    response = await handleMcpProxy(request, env, origin, options);
  } else {
    response = jsonResponse({ error: "not_found" }, 404);
  }

  return withCors(response);
}

export default {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};
