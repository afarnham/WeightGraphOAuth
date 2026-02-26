# WeightGraph OAuth Worker

Cloudflare Worker backend for Withings OAuth2, token refresh, and webhook intake for the WeightGraph iOS app.

## What this service does

- Starts Withings OAuth (`GET /oauth/start`)
- Handles OAuth callback and stores tokens in D1 (`GET /oauth/callback`)
- Completes iOS linking with a short-lived one-time code (`POST /oauth/link/complete`)
- Returns connection status (`GET /api/withings/connection`)
- Fetches measurements from Withings (`GET /api/withings/measurements`)
- Calls Withings notification subscribe/revoke API (`POST /api/withings/notify`)
- Accepts Withings webhook events (`POST /webhooks/withings`)

## Prerequisites

- Cloudflare account
- Withings API app (OAuth2) with callback URL set to:
  - `https://<your-worker-domain>/oauth/callback`
- Node.js 20+

## One-time setup

1. Install dependencies:

```bash
npm install
```

2. Create D1 database:

```bash
npx wrangler d1 create weightgraph_oauth
```

3. Copy the printed `database_id` into `wrangler.jsonc` under `d1_databases[0].database_id`.

4. Apply migrations remotely:

```bash
npm run d1:migrate:remote
```

5. Configure secrets:

```bash
npx wrangler secret put WITHINGS_CLIENT_ID
npx wrangler secret put WITHINGS_CLIENT_SECRET
npx wrangler secret put WITHINGS_REDIRECT_URI
npx wrangler secret put WEBHOOK_SHARED_SECRET
```

`WEBHOOK_SHARED_SECRET` is optional but recommended.

6. Deploy:

```bash
npm run deploy
```

## Local development

1. Copy `.dev.vars.example` to `.dev.vars` and fill real values.
2. Run local migrations:

```bash
npm run d1:migrate:local
```

3. Start dev server:

```bash
npm run dev
```

## iOS integration flow

1. App creates a stable `app_user_id` (e.g. UUID stored in Keychain).
2. App opens:

```text
GET /oauth/start?app_user_id=<id>&client_redirect_uri=<your_app_scheme://oauth-callback>
```

3. User logs into Withings and authorizes.
4. Worker callback redirects to your app URI with:
   - `status=success`
   - `app_user_id`
   - `link_code`
5. App calls:

```text
POST /oauth/link/complete
{
  "app_user_id": "...",
  "link_code": "..."
}
```

6. App fetches data with:

```text
GET /api/withings/measurements?app_user_id=<id>&lastupdate=<unix_seconds>
```

## Endpoint reference

### `GET /health`
Simple health check.

### `GET /oauth/start`
Query params:
- `app_user_id` (required)
- `client_redirect_uri` (required)
- `response_mode=json` (optional; returns auth URL instead of 302 redirect)

### `GET /oauth/callback`
Withings OAuth redirect target. Must match your Withings app configuration.

### `POST /oauth/link/complete`
Body:

```json
{
  "app_user_id": "user-123",
  "link_code": "code-from-callback"
}
```

### `GET /api/withings/connection`
Query params:
- `app_user_id` (required)

### `GET /api/withings/measurements`
Query params:
- `app_user_id` (required)
- Any supported Withings `getmeas` query values: `lastupdate`, `startdate`, `enddate`, `offset`, `limit`, `meastype`, `category`.

### `POST /api/withings/notify`
Body:

```json
{
  "app_user_id": "user-123",
  "action": "subscribe",
  "appli": "1",
  "callback_url": "https://your-worker-domain/webhooks/withings?secret=<same-secret>"
}
```

### `POST /webhooks/withings`
Accepts Withings webhook payload. Saves raw events to D1.

## Notes

- This implementation expects all app-to-worker requests to be authenticated at another layer if needed. For a production multi-user app, add auth before allowing arbitrary `app_user_id` access.
- Tokens are stored encrypted at rest by Cloudflare D1. For stricter controls, add app-layer encryption before storing access/refresh tokens.
- Webhook events are persisted in `webhook_events` and can be consumed by a follow-up background job.
