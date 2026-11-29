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

Open http://localhost:3000. The application shell is a development scaffold; authentication, organization workflows, billing and live metrics are not enabled yet.

## Environment

Configure the variables in `.env.example` through the deployment secret manager. Never expose Keycloak client secrets, gateway administrator keys, partner tokens or database credentials through `NEXT_PUBLIC_*` variables.

## Health endpoint

`GET /api/health` returns the web service status and whether identity/gateway configuration values are present. It does not authenticate to or verify the availability of those services.

## Architecture

- Next.js App Router and TypeScript.
- Tailwind CSS v4.
- Keycloak OIDC is the planned identity provider.
- IILP Gateway is accessed only from server-side code.
- INFILINK Sentinel is a separate monitoring/security service.

Before production, implement and test OIDC authorization-code flow with PKCE, secure HTTP-only session cookies, CSRF protections, server-side role/tenant authorization, API proxying, CSP, rate limits and end-to-end tests.
