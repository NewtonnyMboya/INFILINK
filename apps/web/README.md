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

## Environment

Configure the variables in `.env.example` through the deployment secret manager. Never expose Keycloak client secrets, IILP administrator keys, partner tokens or database credentials through `NEXT_PUBLIC_*` variables.

### IILP primary endpoint

INFILINK uses the deployed IILP Gateway as its primary integration endpoint:

```
https://infilink-iilp-gateway-m95c9r.v2.appdeploy.ai/api/iilp/v1
```

Set `IILP_GATEWAY_URL` to this API base in the INFILINK web runtime environment. Set `IILP_ADMIN_KEY` only in the deployment's secret manager. Do not commit the key, place it in client-side code, or send it to the browser.

Gateway routes currently defined by the IILP v1 deployment:
- `GET /health` — gateway health.
- `GET /status` — gateway status.
- `GET|POST /messages` — IILP message API.

The web application should access IILP through server-side routes/BFF. Do not have browser clients call the administrator endpoint directly. The deployed endpoint is a project-specific IILP v1 implementation, not a claim of a published international standard.

## Health endpoint

`GET /api/health` returns the web service status and whether identity/gateway configuration values are present. It does not authenticate to or verify the availability of those services.

## Architecture

- Next.js App Router and TypeScript.
- Keycloak OIDC is the identity provider.
- IILP Gateway is the primary integration endpoint and is accessed only from server-side code.
- INFILINK Sentinel is a separate monitoring/security service.
- Public traffic uses HTTPS; IILP remains the application integration protocol/API behind the secure edge.

Before production, implement and test OIDC authorization-code flow with PKCE, secure HTTP-only session cookies, CSRF protections, server-side role/tenant authorization, API proxying, CSP, rate limits and end-to-end tests.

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

Do not alter the existing `infilink` realm or `infilink-adnin-api` client. This change configures the IILP endpoint in the web application's environment template; it does not set production runtime secrets, modify Keycloak clients, or prove that live sign-in succeeds. The dashboard remains a non-privileged scaffold until server-side organization membership and role authorization are implemented.

## Validation

Run `npm install`, `npm run lint` and `npm run build` from `apps/web/`. The repository CI workflow runs the lint and build checks for web changes.
