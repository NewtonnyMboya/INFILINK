# INFILINK Ecosystem Repository Governance

## Canonical repository

The canonical source repository for all INFILINK ecosystem work is:

- Repository: https://github.com/NewtonnyMboya/INFILINK
- Default branch: `main`
- Development branch currently used for web foundation work: `feat/infilink-web-foundation`

All future INFILINK ecosystem design, implementation, documentation, infrastructure-as-code, security, integrations, tests, CI/CD and release work must be maintained in this repository unless the owner explicitly authorizes a separate repository.

## Ecosystem scope

This repository is the system of record for:

- INFILINK web application and commercial control plane (`apps/web/`).
- International InfiLink Protocol (IILP) gateway, partner registry and delivery workers (`services/iilp-gateway/`).
- INFILINK SENTINEL security and observability (`services/sentinel/`).
- Protocol contracts and versioned schemas (`contracts/`).
- Cloud infrastructure, deployment and operations (`infra/`, as introduced).
- Architecture, security, operational procedures and governance (`docs/`).

## Branch and change policy

- Keep `main` as the default stable integration branch.
- Develop substantial features on descriptive feature branches.
- Open pull requests to `main` for review, CI checks and integration.
- Do not force-push, delete branches, change repository visibility or alter repository settings without explicit authorization.
- Do not claim a feature is deployed or production-ready solely because code or documentation has been committed.
- Preserve existing working configurations and review migrations before applying them.

## Security and operational policy

- Never commit passwords, API keys, partner tokens, private keys, database URLs or production secrets.
- Store runtime secrets in the deployment secret manager.
- Enforce least privilege, tenant isolation, auditability, backup and restore testing.
- Require automated tests and security review for authentication, authorization, financial integrations and data isolation.
- Treat provider integrations as inactive until official onboarding, credentials, sandbox tests and approval are complete.

## Cross-project consolidation

When work originates in another INFILINK-related repository or project, first inspect its ownership, branch state, dependencies, licenses and deployment configuration. Then integrate the relevant source, documentation or migration into this canonical repository through a reviewed branch and pull request. Do not blindly overwrite or delete source repositories.

## Assistant workflow

For future INFILINK ecosystem tasks, use this repository as the default project context. Inspect the current default branch and relevant feature branches before changes, preserve existing work, commit changes to a suitable branch, verify the resulting files and report exact commit and deployment status.
