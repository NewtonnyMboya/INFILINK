# Staging preflight hardening — 2026-12-01

## Scope

Hardened `deploy/preflight-federation-pair.py` so malformed or incomplete operator-supplied configuration fails closed with actionable errors rather than leaking a Python traceback. No secret values are printed.

## Changes

- Require a non-placeholder PostgreSQL URL, admin key and token pepper; enforce the existing minimum 32-character secret length without indexing missing keys.
- Parse worker endpoint and peer-token maps as JSON objects and reject malformed JSON, arrays/scalars, and endpoint/token key mismatches.
- Require receiver-issued peer tokens to be non-placeholder strings of at least 32 characters.
- Preserve reciprocal remote-CA validation, endpoint reciprocity, PostgreSQL TLS verification, SAN/EKU/key-pair checks and restricted private-key permissions.
- Add regression tests for missing admin key, malformed peer JSON, endpoint/token peer mismatch and short peer token.

## Verification

- Dedicated preflight tests: **6 passed**.
- Full IILP gateway suite with both disposable PostgreSQL databases configured (`iilp_merge_test` and `iilp_receiver_test`): **91 passed, 1 warning, 161.08 seconds**.
- Python bytecode compilation: passed.
- `git diff --check`: passed.

The single warning is the existing Starlette deprecation notice for using `httpx` with `starlette.testclient`, which recommends `httpx2`.

## Deployment boundary

This milestone improves deployment preflight validation and automated test coverage only. The Docker client is present, but the Docker daemon is not reachable in the Android/PRoot environment. No staging containers were started, no public DNS or production certificates were provisioned, and no independently hosted west/east gateway canary was executed. Independent-host staging remains a promotion gate.
