import { base64UrlDecode } from "./crypto.mjs";

export const GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
export const GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
export const GOOGLE_USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo";
export const COLAB_SCOPE = "https://www.googleapis.com/auth/colaboratory";

const decoder = new TextDecoder();

export function buildGoogleAuthUrl({ clientId, redirectUri, state, loginHint }) {
  const url = new URL(GOOGLE_AUTH_ENDPOINT);
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", `${COLAB_SCOPE} openid email`);
  url.searchParams.set("access_type", "offline");
  url.searchParams.set("prompt", "consent");
  url.searchParams.set("include_granted_scopes", "true");
  url.searchParams.set("state", state);
  if (loginHint) {
    url.searchParams.set("login_hint", loginHint);
  }
  return url.toString();
}

export async function exchangeGoogleCode({
  code,
  clientId,
  clientSecret,
  redirectUri,
  fetchImpl = fetch,
}) {
  const body = new URLSearchParams({
    code,
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uri: redirectUri,
    grant_type: "authorization_code",
  });
  const res = await fetchImpl(GOOGLE_TOKEN_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) {
    const detail = data.error_description || data.error || `HTTP ${res.status}`;
    throw new Error(`Google token exchange failed: ${detail}`);
  }
  return data;
}

export async function refreshGoogleAccessToken({
  refreshToken,
  clientId,
  clientSecret,
  fetchImpl = fetch,
}) {
  const body = new URLSearchParams({
    refresh_token: refreshToken,
    client_id: clientId,
    client_secret: clientSecret,
    grant_type: "refresh_token",
  });
  const res = await fetchImpl(GOOGLE_TOKEN_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) {
    const detail = data.error_description || data.error || `HTTP ${res.status}`;
    throw new Error(`Google token refresh failed: ${detail}`);
  }
  return data;
}

/**
 * Extracts the email claim from a Google ID token returned directly over TLS from Google's token endpoint.
 */
export function extractEmailFromIdToken(idToken) {
  if (typeof idToken !== "string") {
    return null;
  }
  const parts = idToken.split(".");
  if (parts.length !== 3) {
    return null;
  }
  try {
    const payload = JSON.parse(decoder.decode(base64UrlDecode(parts[1])));
    if (typeof payload.email === "string" && payload.email_verified !== false) {
      return payload.email.toLowerCase();
    }
    return null;
  } catch {
    return null;
  }
}

export async function resolveGoogleEmail(tokenResponse, fetchImpl = fetch) {
  const fromIdToken = extractEmailFromIdToken(tokenResponse.id_token);
  if (fromIdToken) {
    return fromIdToken;
  }
  try {
    const res = await fetchImpl(GOOGLE_USERINFO_ENDPOINT, {
      headers: { Authorization: `Bearer ${tokenResponse.access_token}` },
    });
    if (!res.ok) {
      return null;
    }
    const info = await res.json();
    if (typeof info.email === "string" && info.email_verified !== false) {
      return info.email.toLowerCase();
    }
  } catch {
    return null;
  }
  return null;
}

export function isEmailAllowed(email, allowedEmailsEnv) {
  if (!allowedEmailsEnv || !allowedEmailsEnv.trim()) {
    return true;
  }
  if (!email) {
    return false;
  }
  const normalized = email.trim().toLowerCase();
  const allowed = allowedEmailsEnv
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  if (allowed.length === 0) {
    return true;
  }
  return allowed.includes(normalized);
}
