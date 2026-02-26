interface Env {
  DB: D1Database;
  WITHINGS_CLIENT_ID: string;
  WITHINGS_CLIENT_SECRET: string;
  WITHINGS_REDIRECT_URI: string;
  WITHINGS_AUTH_BASE: string;
  WITHINGS_TOKEN_URL: string;
  WITHINGS_MEASURE_URL: string;
  WITHINGS_NOTIFY_URL: string;
  WITHINGS_SCOPE: string;
  OAUTH_STATE_TTL_SECONDS: string;
  IOS_LINK_CODE_TTL_SECONDS: string;
  WEBHOOK_SHARED_SECRET?: string;
}

type JsonPrimitive = string | number | boolean | null;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

interface WithingsTokenResponse {
  status: number;
  error?: string;
  body?: {
    userid: number | string;
    access_token: string;
    refresh_token: string;
    expires_in: number;
    scope?: string;
    token_type?: string;
  };
}

interface TokenRow {
  app_user_id: string;
  withings_user_id: string;
  access_token: string;
  refresh_token: string;
  token_type: string;
  scope: string | null;
  expires_at: number;
}

const MIN_REFRESH_BUFFER_SECONDS = 60;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      if (request.method === "OPTIONS") {
        return withCors(new Response(null, { status: 204 }));
      }

      const url = new URL(request.url);
      const path = normalizePath(url.pathname);
      const method = request.method === "HEAD" ? "GET" : request.method;

      if (path === "/health" && method === "GET") {
        return json({ ok: true, service: "weightgraph-oauth" });
      }

      if (path === "/oauth/start" && method === "GET") {
        return handleOAuthStart(request, env);
      }

      if (path === "/oauth/callback" && method === "GET") {
        return handleOAuthCallback(request, env);
      }

      if (path === "/oauth/link/complete" && method === "POST") {
        return handleLinkComplete(request, env);
      }

      if (path === "/api/withings/connection" && method === "GET") {
        return handleConnectionStatus(request, env);
      }

      if (path === "/api/withings/measurements" && method === "GET") {
        return handleGetMeasurements(request, env);
      }

      if (path === "/api/withings/notify" && method === "POST") {
        return handleNotify(request, env);
      }

      if (path === "/webhooks/withings" && method === "POST") {
        return handleWithingsWebhook(request, env);
      }

      return json({ error: "Not found" }, 404);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unexpected error";
      return json({ error: message }, 500);
    }
  }
};

async function handleOAuthStart(request: Request, env: Env): Promise<Response> {
  const now = nowSeconds();
  await cleanupExpiredRows(env, now);

  const url = new URL(request.url);
  const appUserId = url.searchParams.get("app_user_id")?.trim();
  const clientRedirectUri = url.searchParams.get("client_redirect_uri")?.trim();
  const responseMode = url.searchParams.get("response_mode")?.trim();

  if (!appUserId || !clientRedirectUri) {
    return json({ error: "Missing app_user_id or client_redirect_uri" }, 400);
  }
  if (!isSafeClientRedirect(clientRedirectUri)) {
    return json({ error: "Invalid client_redirect_uri" }, 400);
  }

  const state = randomUrlSafe(32);
  const ttl = parseInt(env.OAUTH_STATE_TTL_SECONDS, 10) || 600;
  const expiresAt = now + ttl;

  await env.DB.prepare(
    `INSERT INTO oauth_states(state, app_user_id, client_redirect_uri, created_at, expires_at)
     VALUES(?1, ?2, ?3, ?4, ?5)`
  )
    .bind(state, appUserId, clientRedirectUri, now, expiresAt)
    .run();

  const authUrl = new URL(env.WITHINGS_AUTH_BASE);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", env.WITHINGS_CLIENT_ID);
  authUrl.searchParams.set("scope", env.WITHINGS_SCOPE);
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("redirect_uri", env.WITHINGS_REDIRECT_URI);

  if (responseMode === "json") {
    return json({ authorization_url: authUrl.toString(), state });
  }

  return withCors(Response.redirect(authUrl.toString(), 302));
}

async function handleOAuthCallback(request: Request, env: Env): Promise<Response> {
  const now = nowSeconds();
  const url = new URL(request.url);

  const state = url.searchParams.get("state")?.trim();
  const code = url.searchParams.get("code")?.trim();
  const authError = url.searchParams.get("error")?.trim();

  if (!state && !code && !authError) {
    return withCors(new Response("Withings OAuth callback endpoint is reachable.", { status: 200 }));
  }

  if (!state) {
    return json({ error: "Missing state" }, 400);
  }

  const stateRow = await env.DB.prepare(
    `SELECT app_user_id, client_redirect_uri, expires_at
     FROM oauth_states
     WHERE state = ?1`
  )
    .bind(state)
    .first<{ app_user_id: string; client_redirect_uri: string; expires_at: number }>();

  await env.DB.prepare(`DELETE FROM oauth_states WHERE state = ?1`).bind(state).run();

  if (!stateRow || stateRow.expires_at < now) {
    return json({ error: "OAuth state is invalid or expired" }, 400);
  }

  const callbackToApp = new URL(stateRow.client_redirect_uri);

  if (authError) {
    callbackToApp.searchParams.set("status", "error");
    callbackToApp.searchParams.set("message", authError);
    return withCors(Response.redirect(callbackToApp.toString(), 302));
  }

  if (!code) {
    callbackToApp.searchParams.set("status", "error");
    callbackToApp.searchParams.set("message", "Missing authorization code");
    return withCors(Response.redirect(callbackToApp.toString(), 302));
  }

  const tokenResponse = await fetchWithingsToken(env, {
    action: "requesttoken",
    grant_type: "authorization_code",
    code,
    redirect_uri: env.WITHINGS_REDIRECT_URI
  });

  if (tokenResponse.status !== 0 || !tokenResponse.body) {
    callbackToApp.searchParams.set("status", "error");
    callbackToApp.searchParams.set("message", tokenResponse.error ?? "Token exchange failed");
    return withCors(Response.redirect(callbackToApp.toString(), 302));
  }

  const expiresAt = now + Number(tokenResponse.body.expires_in || 0);
  const withingsUserId = String(tokenResponse.body.userid);
  const tokenType = tokenResponse.body.token_type || "Bearer";

  await env.DB.prepare(
    `INSERT INTO withings_tokens(
       app_user_id, withings_user_id, access_token, refresh_token, token_type, scope, expires_at, created_at, updated_at
     ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
     ON CONFLICT(app_user_id) DO UPDATE SET
       withings_user_id = excluded.withings_user_id,
       access_token = excluded.access_token,
       refresh_token = excluded.refresh_token,
       token_type = excluded.token_type,
       scope = excluded.scope,
       expires_at = excluded.expires_at,
       updated_at = excluded.updated_at`
  )
    .bind(
      stateRow.app_user_id,
      withingsUserId,
      tokenResponse.body.access_token,
      tokenResponse.body.refresh_token,
      tokenType,
      tokenResponse.body.scope ?? null,
      expiresAt,
      now,
      now
    )
    .run();

  const linkCode = randomUrlSafe(24);
  const linkTTL = parseInt(env.IOS_LINK_CODE_TTL_SECONDS, 10) || 180;
  await env.DB.prepare(
    `INSERT INTO link_codes(code, app_user_id, withings_user_id, created_at, expires_at, consumed_at)
     VALUES(?1, ?2, ?3, ?4, ?5, NULL)`
  )
    .bind(linkCode, stateRow.app_user_id, withingsUserId, now, now + linkTTL)
    .run();

  callbackToApp.searchParams.set("status", "success");
  callbackToApp.searchParams.set("app_user_id", stateRow.app_user_id);
  callbackToApp.searchParams.set("link_code", linkCode);
  return withCors(Response.redirect(callbackToApp.toString(), 302));
}

async function handleLinkComplete(request: Request, env: Env): Promise<Response> {
  const now = nowSeconds();
  await cleanupExpiredRows(env, now);

  const body = await parseJsonBody(request);
  const appUserId = asString(body.app_user_id);
  const linkCode = asString(body.link_code);

  if (!appUserId || !linkCode) {
    return json({ error: "Missing app_user_id or link_code" }, 400);
  }

  const row = await env.DB.prepare(
    `SELECT code, app_user_id, withings_user_id, expires_at, consumed_at
     FROM link_codes
     WHERE code = ?1`
  )
    .bind(linkCode)
    .first<{
      code: string;
      app_user_id: string;
      withings_user_id: string;
      expires_at: number;
      consumed_at: number | null;
    }>();

  if (!row || row.app_user_id !== appUserId || row.expires_at < now || row.consumed_at !== null) {
    return json({ error: "Invalid or expired link code" }, 400);
  }

  await env.DB.prepare(
    `UPDATE link_codes
     SET consumed_at = ?2
     WHERE code = ?1`
  )
    .bind(linkCode, now)
    .run();

  return json({ ok: true, connected: true, app_user_id: appUserId, withings_user_id: row.withings_user_id });
}

async function handleConnectionStatus(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const appUserId = url.searchParams.get("app_user_id")?.trim();
  if (!appUserId) {
    return json({ error: "Missing app_user_id" }, 400);
  }

  const row = await env.DB.prepare(
    `SELECT withings_user_id, expires_at
     FROM withings_tokens
     WHERE app_user_id = ?1`
  )
    .bind(appUserId)
    .first<{ withings_user_id: string; expires_at: number }>();

  if (!row) {
    return json({ connected: false });
  }

  return json({
    connected: true,
    app_user_id: appUserId,
    withings_user_id: row.withings_user_id,
    access_token_expires_at: row.expires_at
  });
}

async function handleGetMeasurements(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const appUserId = url.searchParams.get("app_user_id")?.trim();
  if (!appUserId) {
    return json({ error: "Missing app_user_id" }, 400);
  }

  const token = await getValidToken(env, appUserId);

  const params = new URLSearchParams();
  params.set("action", "getmeas");

  const passthroughKeys = [
    "meastype",
    "category",
    "startdate",
    "enddate",
    "lastupdate",
    "offset",
    "limit"
  ];
  for (const key of passthroughKeys) {
    const value = url.searchParams.get(key);
    if (value !== null && value !== "") {
      params.set(key, value);
    }
  }

  const firstAttempt = await callWithingsApi(env.WITHINGS_MEASURE_URL, token.access_token, params);
  let payload = await firstAttempt.json<WithingsApiEnvelope>();

  if (payload.status === 401 || payload.status === 2555) {
    const refreshed = await forceRefreshToken(env, appUserId, token.refresh_token);
    const retry = await callWithingsApi(env.WITHINGS_MEASURE_URL, refreshed.access_token, params);
    payload = await retry.json<WithingsApiEnvelope>();
  }

  return json(payload);
}

async function handleNotify(request: Request, env: Env): Promise<Response> {
  const body = await parseJsonBody(request);
  const appUserId = asString(body.app_user_id);
  const action = asString(body.action);
  const appli = asString(body.appli) || "1";
  const callbackUrl = asString(body.callback_url);

  if (!appUserId || !action) {
    return json({ error: "Missing app_user_id or action" }, 400);
  }
  if (action === "subscribe" && !callbackUrl) {
    return json({ error: "Missing callback_url for subscribe" }, 400);
  }

  const token = await getValidToken(env, appUserId);
  const params = new URLSearchParams();
  params.set("action", action);
  params.set("appli", appli);

  if (callbackUrl) {
    params.set("callbackurl", callbackUrl);
  }

  const response = await callWithingsApi(env.WITHINGS_NOTIFY_URL, token.access_token, params);
  const payload = await response.json<WithingsApiEnvelope>();
  return json(payload);
}

async function handleWithingsWebhook(request: Request, env: Env): Promise<Response> {
  const now = nowSeconds();
  const contentType = request.headers.get("content-type") ?? "";
  const rawBody = await request.text();

  let payload: Record<string, JsonValue> = {};
  if (contentType.includes("application/json")) {
    payload = JSON.parse(rawBody) as Record<string, JsonValue>;
  } else {
    const form = new URLSearchParams(rawBody);
    payload = Object.fromEntries(form.entries());
  }

  if (env.WEBHOOK_SHARED_SECRET) {
    const provided = asString(payload.secret);
    if (!provided || provided !== env.WEBHOOK_SHARED_SECRET) {
      return json({ error: "Webhook secret mismatch" }, 401);
    }
  }

  const withingsUserId = asString(payload.userid);
  const appUserId = withingsUserId
    ? (
        await env.DB.prepare(
          `SELECT app_user_id FROM withings_tokens WHERE withings_user_id = ?1 LIMIT 1`
        )
          .bind(withingsUserId)
          .first<{ app_user_id: string }>()
      )?.app_user_id ?? null
    : null;

  await env.DB.prepare(
    `INSERT INTO webhook_events(id, app_user_id, withings_user_id, event_type, raw_payload, received_at)
     VALUES(?1, ?2, ?3, ?4, ?5, ?6)`
  )
    .bind(
      randomUrlSafe(20),
      appUserId,
      withingsUserId,
      asString(payload.appli),
      rawBody,
      now
    )
    .run();

  return json({ ok: true });
}

async function getValidToken(env: Env, appUserId: string): Promise<TokenRow> {
  const row = await env.DB.prepare(
    `SELECT app_user_id, withings_user_id, access_token, refresh_token, token_type, scope, expires_at
     FROM withings_tokens
     WHERE app_user_id = ?1`
  )
    .bind(appUserId)
    .first<TokenRow>();

  if (!row) {
    throw new Error("Withings account is not connected for this app_user_id");
  }

  const now = nowSeconds();
  if (row.expires_at - now <= MIN_REFRESH_BUFFER_SECONDS) {
    return forceRefreshToken(env, appUserId, row.refresh_token);
  }

  return row;
}

async function forceRefreshToken(env: Env, appUserId: string, refreshToken: string): Promise<TokenRow> {
  const now = nowSeconds();
  const tokenResponse = await fetchWithingsToken(env, {
    action: "requesttoken",
    grant_type: "refresh_token",
    refresh_token: refreshToken
  });

  if (tokenResponse.status !== 0 || !tokenResponse.body) {
    throw new Error(tokenResponse.error ?? "Failed to refresh token");
  }

  const expiresAt = now + Number(tokenResponse.body.expires_in || 0);
  const updated: TokenRow = {
    app_user_id: appUserId,
    withings_user_id: String(tokenResponse.body.userid),
    access_token: tokenResponse.body.access_token,
    refresh_token: tokenResponse.body.refresh_token,
    token_type: tokenResponse.body.token_type || "Bearer",
    scope: tokenResponse.body.scope ?? null,
    expires_at: expiresAt
  };

  await env.DB.prepare(
    `UPDATE withings_tokens
     SET withings_user_id = ?2,
         access_token = ?3,
         refresh_token = ?4,
         token_type = ?5,
         scope = ?6,
         expires_at = ?7,
         updated_at = ?8
     WHERE app_user_id = ?1`
  )
    .bind(
      appUserId,
      updated.withings_user_id,
      updated.access_token,
      updated.refresh_token,
      updated.token_type,
      updated.scope,
      updated.expires_at,
      now
    )
    .run();

  return updated;
}

async function fetchWithingsToken(
  env: Env,
  fields: Record<string, string>
): Promise<WithingsTokenResponse> {
  const params = new URLSearchParams();
  params.set("client_id", env.WITHINGS_CLIENT_ID);
  params.set("client_secret", env.WITHINGS_CLIENT_SECRET);

  for (const [key, value] of Object.entries(fields)) {
    params.set(key, value);
  }

  const response = await fetch(env.WITHINGS_TOKEN_URL, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded"
    },
    body: params
  });

  if (!response.ok) {
    throw new Error(`Withings token endpoint failed (${response.status})`);
  }

  return response.json<WithingsTokenResponse>();
}

interface WithingsApiEnvelope {
  status: number;
  error?: string;
  body?: Record<string, JsonValue>;
}

async function callWithingsApi(url: string, accessToken: string, params: URLSearchParams): Promise<Response> {
  return fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Bearer ${accessToken}`
    },
    body: params
  });
}

async function cleanupExpiredRows(env: Env, now: number): Promise<void> {
  await Promise.all([
    env.DB.prepare(`DELETE FROM oauth_states WHERE expires_at < ?1`).bind(now).run(),
    env.DB.prepare(`DELETE FROM link_codes WHERE expires_at < ?1 AND consumed_at IS NOT NULL`).bind(now).run()
  ]);
}

function asString(value: JsonValue | undefined): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function isSafeClientRedirect(uri: string): boolean {
  try {
    const parsed = new URL(uri);
    if (parsed.protocol === "https:") {
      return true;
    }
    if (parsed.protocol.endsWith(":")) {
      return parsed.protocol !== "javascript:" && parsed.protocol !== "data:";
    }
    return false;
  } catch {
    return false;
  }
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function normalizePath(path: string): string {
  if (path.length > 1 && path.endsWith("/")) {
    return path.slice(0, -1);
  }
  return path;
}

function randomUrlSafe(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  const base64 = btoa(String.fromCharCode(...bytes));
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function parseJsonBody(request: Request): Promise<Record<string, JsonValue>> {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    throw new Error("Expected application/json body");
  }
  return request.json<Record<string, JsonValue>>();
}

function json(body: unknown, status = 200): Response {
  const response = new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8"
    }
  });
  return withCors(response);
}

function withCors(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.set("access-control-allow-origin", "*");
  headers.set("access-control-allow-methods", "GET,POST,OPTIONS");
  headers.set("access-control-allow-headers", "content-type,authorization");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}
