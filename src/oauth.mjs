import {
  computePkceS256,
  deriveHmacSecret,
  randomId,
  sealToken,
  timingSafeEqual,
  unsealToken,
} from "./crypto.mjs";
import {
  buildGoogleAuthUrl,
  exchangeGoogleCode,
  isEmailAllowed,
  refreshGoogleAccessToken,
  resolveGoogleEmail,
} from "./google-oauth.mjs";

const DEFAULT_ALLOWED_HTTPS_HOSTS = [
  "*.googleusercontent.com",
  "gemini.google.com",
  "chatgpt.com",
  "chat.openai.com",
  "claude.ai",
];

const STATE_TTL_SEC = 600;
const AUTH_CODE_TTL_SEC = 120;
const ACCESS_TOKEN_TTL_SEC = 3600;
const REFRESH_TOKEN_TTL_SEC = 60 * 60 * 24 * 30;
const DCR_PREFIX = "dcr_";

export function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

export function oauthError(error, description, status = 400, extraHeaders = {}) {
  return jsonResponse(
    {
      error,
      error_description: description,
    },
    status,
    extraHeaders,
  );
}

export function buildWwwAuthenticate(origin) {
  return `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp", scope="colab"`;
}

export function getProtectedResourceMetadata(origin) {
  return {
    resource: `${origin}/mcp`,
    authorization_servers: [origin],
    bearer_methods_supported: ["header"],
    scopes_supported: ["colab"],
  };
}

export function getAuthorizationServerMetadata(origin) {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/authorize`,
    token_endpoint: `${origin}/token`,
    registration_endpoint: `${origin}/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    scopes_supported: ["colab"],
    authorization_response_iss_parameter_supported: true,
  };
}

function hostMatchesPattern(hostname, pattern) {
  const host = hostname.toLowerCase();
  const pat = pattern.trim().toLowerCase();
  if (!pat) {
    return false;
  }
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(1);
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === pat;
}

export function isAllowedRedirectUri(uriString, env = {}) {
  let url;
  try {
    url = new URL(uriString);
  } catch {
    return false;
  }
  if (url.hash) {
    return false;
  }
  const host = url.hostname.toLowerCase();
  if (url.protocol === "http:") {
    return host === "localhost" || host === "127.0.0.1" || host === "[::1]";
  }
  if (url.protocol !== "https:") {
    return false;
  }
  const extra = (env.ALLOWED_REDIRECT_HOSTS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const patterns = [...DEFAULT_ALLOWED_HTTPS_HOSTS, ...extra];
  return patterns.some((pattern) => hostMatchesPattern(host, pattern));
}

async function resolveClient(clientId, env) {
  if (!clientId || typeof clientId !== "string") {
    return null;
  }
  if (env.MCP_CLIENT_ID && timingSafeEqual(clientId, env.MCP_CLIENT_ID)) {
    return {
      clientId: env.MCP_CLIENT_ID,
      type: "static",
      redirectUris: null,
      authMethod: env.MCP_CLIENT_SECRET ? "client_secret_post" : "none",
      clientSecret: env.MCP_CLIENT_SECRET || null,
    };
  }
  if (clientId.startsWith(DCR_PREFIX)) {
    const data = await unsealToken(
      clientId.slice(DCR_PREFIX.length),
      env.TOKEN_ENCRYPTION_KEY,
      "dcr-client",
    );
    if (!data || data.t !== "dcr" || !Array.isArray(data.u)) {
      return null;
    }
    const authMethod = data.m || "none";
    const clientSecret =
      authMethod === "none" ? null : await deriveHmacSecret(clientId, env.TOKEN_ENCRYPTION_KEY);
    return {
      clientId,
      type: "dcr",
      redirectUris: data.u,
      authMethod,
      clientSecret,
    };
  }
  return null;
}

function isRedirectUriPermittedForClient(client, redirectUri, env) {
  if (!isAllowedRedirectUri(redirectUri, env)) {
    return false;
  }
  if (client.type === "dcr") {
    return client.redirectUris.includes(redirectUri);
  }
  return true;
}

export async function handleRegister(request, env) {
  if (request.method !== "POST") {
    return oauthError("invalid_request", "Method must be POST", 405);
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return oauthError("invalid_client_metadata", "Request body must be valid JSON");
  }
  const redirectUris = body?.redirect_uris;
  if (!Array.isArray(redirectUris) || redirectUris.length === 0 || redirectUris.length > 10) {
    return oauthError("invalid_redirect_uri", "redirect_uris must be a non-empty array");
  }
  for (const uri of redirectUris) {
    if (typeof uri !== "string" || !isAllowedRedirectUri(uri, env)) {
      return oauthError("invalid_redirect_uri", `Redirect URI is not allowed: ${uri}`);
    }
  }
  const requestedMethod = body.token_endpoint_auth_method || "none";
  const allowedMethods = ["none", "client_secret_post", "client_secret_basic"];
  if (!allowedMethods.includes(requestedMethod)) {
    return oauthError(
      "invalid_client_metadata",
      `Unsupported token_endpoint_auth_method: ${requestedMethod}`,
    );
  }

  const now = Math.floor(Date.now() / 1000);
  const sealed = await sealToken(
    { t: "dcr", u: redirectUris, m: requestedMethod, iat: now },
    env.TOKEN_ENCRYPTION_KEY,
    "dcr-client",
  );
  const clientId = `${DCR_PREFIX}${sealed}`;
  const response = {
    client_id: clientId,
    client_id_issued_at: now,
    redirect_uris: redirectUris,
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: requestedMethod,
  };
  if (typeof body.client_name === "string" && body.client_name.trim()) {
    response.client_name = body.client_name.trim().slice(0, 128);
  }
  if (requestedMethod !== "none") {
    response.client_secret = await deriveHmacSecret(clientId, env.TOKEN_ENCRYPTION_KEY);
    response.client_secret_expires_at = 0;
  }
  return jsonResponse(response, 201);
}

export async function handleAuthorize(request, env, origin) {
  if (request.method !== "GET") {
    return oauthError("invalid_request", "Method must be GET", 405);
  }
  const url = new URL(request.url);
  const responseType = url.searchParams.get("response_type");
  const clientId = url.searchParams.get("client_id");
  const redirectUri = url.searchParams.get("redirect_uri");
  const state = url.searchParams.get("state") || "";
  const codeChallenge = url.searchParams.get("code_challenge") || "";
  const codeChallengeMethod = url.searchParams.get("code_challenge_method") || "S256";
  const resource = url.searchParams.get("resource") || "";

  const client = await resolveClient(clientId, env);
  if (!client) {
    return oauthError("invalid_client", "Unknown client_id");
  }
  if (!redirectUri || !isRedirectUriPermittedForClient(client, redirectUri, env)) {
    return oauthError("invalid_request", "Invalid or unauthorized redirect_uri");
  }
  if (responseType !== "code") {
    return redirectWithError(redirectUri, "unsupported_response_type", "Only code is supported", state, origin);
  }
  if (client.authMethod === "none" && !codeChallenge) {
    return redirectWithError(redirectUri, "invalid_request", "PKCE code_challenge is required", state, origin);
  }
  if (codeChallenge && codeChallengeMethod !== "S256") {
    return redirectWithError(
      redirectUri,
      "invalid_request",
      "Only S256 code_challenge_method is supported",
      state,
      origin,
    );
  }

  const now = Math.floor(Date.now() / 1000);
  const sealedState = await sealToken(
    {
      t: "st",
      cid: client.clientId,
      ru: redirectUri,
      st: state,
      cc: codeChallenge,
      ccm: codeChallengeMethod,
      res: resource,
      exp: now + STATE_TTL_SEC,
    },
    env.TOKEN_ENCRYPTION_KEY,
    "oauth-state",
  );

  const googleUrl = buildGoogleAuthUrl({
    clientId: env.GOOGLE_CLIENT_ID,
    redirectUri: `${origin}/oauth/callback`,
    state: sealedState,
  });

  return Response.redirect(googleUrl, 302);
}

export async function handleGoogleCallback(request, env, origin, { fetchImpl = fetch } = {}) {
  if (request.method !== "GET") {
    return oauthError("invalid_request", "Method must be GET", 405);
  }
  const url = new URL(request.url);
  const googleError = url.searchParams.get("error");
  const googleCode = url.searchParams.get("code");
  const sealedState = url.searchParams.get("state");

  const pending = await unsealToken(sealedState, env.TOKEN_ENCRYPTION_KEY, "oauth-state");
  if (!pending || pending.t !== "st") {
    return oauthError("invalid_request", "Invalid or expired OAuth state");
  }
  if (googleError) {
    return redirectWithError(
      pending.ru,
      "access_denied",
      `Google authorization failed: ${googleError}`,
      pending.st,
      origin,
    );
  }
  if (!googleCode) {
    return redirectWithError(pending.ru, "invalid_request", "Missing Google authorization code", pending.st, origin);
  }

  let googleTokens;
  try {
    googleTokens = await exchangeGoogleCode({
      code: googleCode,
      clientId: env.GOOGLE_CLIENT_ID,
      clientSecret: env.GOOGLE_CLIENT_SECRET,
      redirectUri: `${origin}/oauth/callback`,
      fetchImpl,
    });
  } catch (err) {
    return redirectWithError(pending.ru, "server_error", err.message, pending.st, origin);
  }

  const email = await resolveGoogleEmail(googleTokens, fetchImpl);
  if (!isEmailAllowed(email, env.ALLOWED_EMAILS)) {
    return redirectWithError(
      pending.ru,
      "access_denied",
      "This Google account is not in ALLOWED_EMAILS",
      pending.st,
      origin,
    );
  }

  const now = Math.floor(Date.now() / 1000);
  const googleExpiresAt = now + (Number(googleTokens.expires_in) || 3600);
  const authCode = await sealToken(
    {
      t: "ac",
      jti: randomId(12),
      cid: pending.cid,
      ru: pending.ru,
      cc: pending.cc,
      ccm: pending.ccm,
      ga: googleTokens.access_token,
      gr: googleTokens.refresh_token || null,
      ge: googleExpiresAt,
      em: email,
      exp: now + AUTH_CODE_TTL_SEC,
    },
    env.TOKEN_ENCRYPTION_KEY,
    "auth-code",
  );

  const callbackUrl = new URL(pending.ru);
  callbackUrl.searchParams.set("code", authCode);
  if (pending.st) {
    callbackUrl.searchParams.set("state", pending.st);
  }
  callbackUrl.searchParams.set("iss", origin);
  return Response.redirect(callbackUrl.toString(), 302);
}

function parseBasicAuth(header) {
  if (!header || !header.startsWith("Basic ")) {
    return null;
  }
  try {
    const decoded = atob(header.slice(6).trim());
    const idx = decoded.indexOf(":");
    if (idx === -1) {
      return null;
    }
    return {
      clientId: decodeURIComponent(decoded.slice(0, idx)),
      clientSecret: decodeURIComponent(decoded.slice(idx + 1)),
    };
  } catch {
    return null;
  }
}

export async function handleToken(request, env, { fetchImpl = fetch } = {}) {
  if (request.method !== "POST") {
    return oauthError("invalid_request", "Method must be POST", 405);
  }
  const contentType = request.headers.get("Content-Type") || "";
  let params;
  if (contentType.includes("application/x-www-form-urlencoded")) {
    params = new URLSearchParams(await request.text());
  } else if (contentType.includes("application/json")) {
    const obj = await request.json().catch(() => null);
    if (!obj || typeof obj !== "object") {
      return oauthError("invalid_request", "Invalid JSON body");
    }
    params = new URLSearchParams();
    for (const [k, v] of Object.entries(obj)) {
      if (v !== undefined && v !== null) {
        params.set(k, String(v));
      }
    }
  } else {
    return oauthError("invalid_request", "Unsupported Content-Type");
  }

  const basic = parseBasicAuth(request.headers.get("Authorization"));
  const clientId = basic?.clientId || params.get("client_id");
  const clientSecret = basic?.clientSecret || params.get("client_secret");
  const grantType = params.get("grant_type");

  const client = await resolveClient(clientId, env);
  if (!client) {
    return oauthError("invalid_client", "Unknown client_id", 401);
  }
  if (client.clientSecret) {
    if (!clientSecret || !timingSafeEqual(clientSecret, client.clientSecret)) {
      return oauthError("invalid_client", "Invalid client_secret", 401);
    }
  }

  const now = Math.floor(Date.now() / 1000);

  if (grantType === "authorization_code") {
    const code = params.get("code");
    const redirectUri = params.get("redirect_uri");
    const codeVerifier = params.get("code_verifier");

    const payload = await unsealToken(code, env.TOKEN_ENCRYPTION_KEY, "auth-code", now);
    if (!payload || payload.t !== "ac") {
      return oauthError("invalid_grant", "Invalid or expired authorization code");
    }
    if (!timingSafeEqual(payload.cid, client.clientId)) {
      return oauthError("invalid_grant", "Authorization code was issued to another client");
    }
    if (redirectUri && payload.ru !== redirectUri) {
      return oauthError("invalid_grant", "redirect_uri mismatch");
    }
    if (payload.cc) {
      if (!codeVerifier) {
        return oauthError("invalid_grant", "Missing PKCE code_verifier");
      }
      const computed = await computePkceS256(codeVerifier);
      if (!timingSafeEqual(computed, payload.cc)) {
        return oauthError("invalid_grant", "Invalid PKCE code_verifier");
      }
    }

    return issueProxyTokens({
      clientId: client.clientId,
      googleAccessToken: payload.ga,
      googleRefreshToken: payload.gr,
      googleExpiresAt: payload.ge,
      email: payload.em,
      env,
      now,
    });
  }

  if (grantType === "refresh_token") {
    const refreshToken = params.get("refresh_token");
    const payload = await unsealToken(refreshToken, env.TOKEN_ENCRYPTION_KEY, "refresh-token", now);
    if (!payload || payload.t !== "rt" || !payload.gr) {
      return oauthError("invalid_grant", "Invalid or expired refresh_token");
    }
    if (!timingSafeEqual(payload.cid, client.clientId)) {
      return oauthError("invalid_grant", "refresh_token was issued to another client");
    }
    let refreshed;
    try {
      refreshed = await refreshGoogleAccessToken({
        refreshToken: payload.gr,
        clientId: env.GOOGLE_CLIENT_ID,
        clientSecret: env.GOOGLE_CLIENT_SECRET,
        fetchImpl,
      });
    } catch (err) {
      return oauthError("invalid_grant", err.message);
    }

    return issueProxyTokens({
      clientId: client.clientId,
      googleAccessToken: refreshed.access_token,
      googleRefreshToken: refreshed.refresh_token || payload.gr,
      googleExpiresAt: now + (Number(refreshed.expires_in) || 3600),
      email: payload.em,
      env,
      now,
    });
  }

  return oauthError("unsupported_grant_type", `Unsupported grant_type: ${grantType}`);
}

async function issueProxyTokens({
  clientId,
  googleAccessToken,
  googleRefreshToken,
  googleExpiresAt,
  email,
  env,
  now,
}) {
  const accessToken = await sealToken(
    {
      t: "at",
      cid: clientId,
      ga: googleAccessToken,
      gr: googleRefreshToken,
      ge: googleExpiresAt,
      em: email,
      exp: now + ACCESS_TOKEN_TTL_SEC,
    },
    env.TOKEN_ENCRYPTION_KEY,
    "access-token",
  );

  const response = {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SEC,
    scope: "colab",
  };

  if (googleRefreshToken) {
    response.refresh_token = await sealToken(
      {
        t: "rt",
        cid: clientId,
        gr: googleRefreshToken,
        em: email,
        exp: now + REFRESH_TOKEN_TTL_SEC,
      },
      env.TOKEN_ENCRYPTION_KEY,
      "refresh-token",
    );
  }

  return jsonResponse(response, 200);
}

function redirectWithError(redirectUri, error, description, state, origin) {
  const url = new URL(redirectUri);
  url.searchParams.set("error", error);
  if (description) {
    url.searchParams.set("error_description", description);
  }
  if (state) {
    url.searchParams.set("state", state);
  }
  url.searchParams.set("iss", origin);
  return Response.redirect(url.toString(), 302);
}
