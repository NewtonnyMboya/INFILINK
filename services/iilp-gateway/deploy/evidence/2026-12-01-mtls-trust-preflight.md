# Two-gateway mTLS trust preflight — 2026-12-01

## Change

Corrected the pair preflight so each receiver's `ca.pem` validates the opposite gateway's client certificate as well as its server certificate. The trust bundles are reciprocal: west trusts east's issuing CA, and east trusts west's issuing CA. This is the expected configuration when gateways have independent CA roots.

Previously, the preflight validated a gateway's own client certificate against its own local CA bundle. That did not prove that the remote receiver trusted the sender's client identity. The corrected check fails closed when the receiving trust bundle does not validate the remote client certificate.

## Automated evidence

- Positive test: independent west/east CA roots, each receiver trusts the opposite CA, valid clientAuth/serverAuth leaves, server SANs and key matches — **passed**.
- Negative test: east's trust bundle is changed to the wrong CA for west's client leaf — preflight rejects the pair — **passed**.
- Full IILP gateway suite with both disposable PostgreSQL federation test databases configured — **87 passed, 1 warning, 160.84 seconds**.
- Python bytecode compilation and `git diff --check` — passed.

The sole warning is the existing Starlette deprecation notice for `httpx` integration with `starlette.testclient`; it does not fail tests.

## Reproduction

```sh
cd services/iilp-gateway
.venv/bin/python -m pytest -q tests/test_federation_preflight.py
IILP_TEST_POSTGRES_URL='postgresql://overflowuid@127.0.0.1:55432/iilp_merge_test' \
IILP_TEST_POSTGRES_PEER_URL='postgresql://overflowuid@127.0.0.1:55432/iilp_receiver_test' \
  .venv/bin/python -m pytest -q
```

The tests generate temporary private keys and certificates under pytest temporary directories. No production keys, tokens, or secrets are stored in this report.

## Boundary

This verifies the preflight's reciprocal CA trust decisions with synthetic independent roots. It does not establish production CA issuance, DNS or public network reachability, deployment to independent hosts, live peer activation, or production readiness.
