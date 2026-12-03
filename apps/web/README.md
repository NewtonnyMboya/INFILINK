# INFILINK Web

Next.js application foundation for the INFILINK commercial control plane.

## Requirements

- Node.js 20.9 or newer
- npm 10 or newer

## Local development

```bash
cd apps/web
cp .env.example .env.local
npm install
npm run dev
```

Open http://localhost:3000.

## Environment and IILP endpoint

Configure variables from `.env.example` in the deployment secret/configuration manager. INFILINK uses the deployed IILP Gateway as its primary integration endpoint:

```
https://infilink-iilp-gateway-m95c9r.v2.appdeploy.ai/api/iilp/v1
```

The API base includes `/api/iilp/v1`. The deployed gateway's published routes are:
- `GET /health` — public gateway health (append to the API base).
- `GET /status` — protected operational status; send `Authorization: Bearer <IILP_ADMIN_KEY>`.
- `POST /messages` — protected IILP envelope validation; send the same bearer authorization.

The live gateway page currently reports healthy status, but also reports that downstream message dispatch is pending adapter configuration. Do not treat an accepted/validated message as delivered. The web health endpoint checks the public IILP `/health` route with a four-second timeout; it does not expose or use the administrator key.

Keep `IILP_ADMIN_KEY` in the runtime secret manager only. Never commit it, expose it through a `NEXT_PUBLIC_*` variable, or send it to browser clients. IILP calls must be made from server-side routes/BFF with authentication and authorization appropriate to the operation.

## Health endpoint

`GET /api/health` returns web status and checks the configured IILP gateway's public health route. It reports identity configuration presence without disclosing issuer secrets or tokens. A gateway timeout or non-success response produces HTTP 503 and a degraded status.

## Architecture

- Next.js App Router and TypeScript.
- Keycloak OIDC is the identity provider.
- IILP Gateway is the primary integration endpoint and is accessed only from server-side code.
- INFILINK Sentinel is a separate monitoring/security service.
- Public browser traffic uses HTTPS; IILP is the application integration protocol/API behind the secure edge.

The first administrator-only IILP BFF routes are implemented at `/api/admin/iilp/partners` and `/api/admin/iilp/federation/peers` (GET and POST), plus partner revoke and federation peer activate/revoke POST actions. They require an Auth.js session carrying the Keycloak realm role `infilink-admin`, call the gateway only from the server, keep `IILP_ADMIN_KEY` out of browser code, disable caching, apply an eight-second upstream timeout, and reject cross-origin POSTs. No browser request receives the gateway administrator credential. Organization/tenant-scoped authorization, CSP, rate limits, and end-to-end tests remain required before production.

## Keycloak sign-in

The web app uses Auth.js (NextAuth v5) with the existing Keycloak realm `infilink` and client `infilink-web`.

Set these values in `.env.local` for local development or in the deployment secret manager:

- `AUTH_SECRET`: generate a unique secret with `npm exec auth secret`.
- `AUTH_KEYCLOAK_ID`: keep `infilink-web`; do not rename the existing client.
- `AUTH_KEYCLOAK_SECRET`: the confidential client secret from Keycloak. Do not paste it into source control or chat.
- `AUTH_KEYCLOAK_ISSUER`: the realm issuer URL, including `/realms/infilink`. The currently known tunnel URL may change if the Cloudflare quick tunnel is recreated.
- `AUTH_TRUST_HOST=true`: only when deployed behind the trusted reverse proxy/tunnel.

Register this exact redirect URI on the existing `infilink-web` client in Keycloak:

```
http://localhost:3000/api/auth/callback/keycloak
```

For the deployed app, also register its exact HTTPS callback URI:
`https://YOUR-WEB-HOST/api/auth/callback/keycloak`.

Do not alter the existing `infilink` realm or `infilink-adnin-api` client. The web app does not set production runtime secrets, modify Keycloak clients, or prove that live sign-in succeeds. The dashboard UI remains a scaffold; the server-side administrator BFF endpoints are implemented separately and require the role mapper described below.


## IILP administrator authorization

The BFF authorizes only the Keycloak realm role `infilink-admin`; `infilink-user` and `infilink-operator` do not grant platform administration. In the existing `infilink` realm, edit the `infilink-web` client's dedicated protocol mappers and add a **User Realm Role** mapper with token claim name `realm_access.roles`, JSON type `String`, multivalued enabled, and inclusion enabled in the ID token and UserInfo response. The Auth.js JWT callback copies only string role names from that OIDC profile into the encrypted server-side session. Verify that a normal user receives no `infilink-admin` claim and that a deliberately assigned administrator receives it before enabling the admin pages.

Set `IILP_GATEWAY_URL` and `IILP_ADMIN_KEY` only in the server runtime. The gateway URL must point to the deployed gateway API; use HTTPS except for loopback development. `IILP_ADMIN_KEY` must be at least 32 characters and match the gateway's configured `IILP_ADMIN_KEY`. The browser must never be given this key.
