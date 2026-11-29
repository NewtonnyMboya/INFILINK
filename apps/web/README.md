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

Before production, implement and test OIDC authorization-code flow with PKCE, secure HTTP-only session cookies, CSRF protections, server-side role/tenant authorization, authenticated IILP proxy routes, CSP, rate limits and end-to-end tests.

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

Do not alter the existing `infilink` realm or `infilink-adnin-api` client. This change configures the IILP endpoint in the web application's environment template and adds a live gateway health probe; it does not set production runtime secrets, modify Keycloak clients, or prove that live sign-in succeeds. The dashboard remains a non-privileged scaffold until server-side organization membership and role authorization are implemented.
