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

## Organization persistence

Organization data is stored in the existing PostgreSQL `infilink` database under the isolated `org` schema. Migration `migrations/001_organizations.sql` creates organizations, memberships, invitations and organization audit events. It is safe to reapply and does not modify the existing `public` identity/audit tables. `src/lib/db.ts` exposes a server-only PostgreSQL pool and transaction helper; database credentials are never sent to browser code.

The local Android/Termux launcher injects `DATABASE_URL` for the dedicated `infilink_web` role. Local development currently permits that role through PostgreSQL `127.0.0.1` only; this trust-based loopback rule is not suitable for a shared host or production. Production must use SCRAM-SHA-256 or certificate authentication, a private network, managed secrets, and tenant authorization in every server-side query. Do not expose `DATABASE_URL` through a `NEXT_PUBLIC_*` variable.

## Architecture

- Next.js App Router and TypeScript.
- Keycloak OIDC is the identity provider.
- IILP Gateway is the primary integration endpoint and is accessed only from server-side code.
- INFILINK Sentinel is a separate monitoring/security service.
- Public browser traffic uses HTTPS; IILP is the application integration protocol/API behind the secure edge.

The first administrator-only IILP BFF routes are implemented at `/api/admin/iilp/partners` and `/api/admin/iilp/federation/peers` (GET and POST), plus partner revoke and federation peer activate/revoke POST actions. They require an Auth.js session carrying the Keycloak realm role `infilink-admin`, call the gateway only from the server, keep `IILP_ADMIN_KEY` out of browser code, disable caching, apply an eight-second upstream timeout, and reject cross-origin POSTs. No browser request receives the gateway administrator credential. Organization/tenant-scoped authorization, CSP, rate limits, and end-to-end tests remain required before production.

## Keycloak sign-in

The web app uses Auth.js (NextAuth v5) with the existing Keycloak realm `infilink` and public client `infilink-web`. The client uses Authorization Code flow with PKCE S256; Auth.js is configured with token endpoint authentication method `none`, so no client secret is sent or stored.

For same-device local development, set these values in `.env.local`:

- `AUTH_SECRET`: a unique random Auth.js session-encryption secret; keep it private.
- `AUTH_KEYCLOAK_ID=infilink-web`: preserve the existing client ID.
- `AUTH_KEYCLOAK_ISSUER=http://127.0.0.1:8180/realms/infilink`: local-only issuer while Keycloak is listening on port 8180 on the same device.
- `NEXT_PUBLIC_APP_URL=http://127.0.0.1:8080`: local nginx application origin.
- `AUTH_TRUST_HOST=true`: only behind the trusted local nginx reverse proxy.

In the existing `infilink-web` client's valid redirect URIs, add:

```
http://127.0.0.1:8080/api/auth/callback/keycloak
```

Add `http://127.0.0.1:8080` to Web Origins. Keep Standard Flow enabled, Implicit Flow disabled, and PKCE method set to `S256`. If using `localhost` rather than `127.0.0.1`, register the matching callback and origin separately.

For remote or production access, replace the loopback issuer and app origin with stable HTTPS hostnames reachable by both the browser and the Auth.js server, then register the exact HTTPS callback URI. Do not use the local loopback issuer for remote clients. Do not alter the existing `infilink` realm or `infilink-adnin-api` client. The web app does not set production runtime secrets, modify Keycloak clients, or claim live sign-in until the callback has been tested.


## IILP administrator authorization

The BFF authorizes only the Keycloak realm role `infilink-admin`; `infilink-user` and `infilink-operator` do not grant platform administration. In the existing `infilink` realm, edit the `infilink-web` client's dedicated protocol mappers and add a **User Realm Role** mapper with token claim name `realm_access.roles`, JSON type `String`, multivalued enabled, and inclusion enabled in the ID token and UserInfo response. The Auth.js JWT callback copies only string role names from that OIDC profile into the encrypted server-side session. Verify that a normal user receives no `infilink-admin` claim and that a deliberately assigned administrator receives it before enabling the admin pages.

Set `IILP_GATEWAY_URL` and `IILP_ADMIN_KEY` only in the server runtime. The gateway URL must point to the deployed gateway API; use HTTPS except for loopback development. `IILP_ADMIN_KEY` must be at least 32 characters and match the gateway's configured `IILP_ADMIN_KEY`. The browser must never be given this key.
