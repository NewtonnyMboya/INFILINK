# IILP Global Naming and Resolution Policy 1.0

Status: v1 implementation foundation with signed registry lifecycle, resolver API, independent client verification and pinned-key trust policy. Ownership proof and production registrar operations remain operator-controlled follow-on work.

## Canonical form

The v1 namespace authority is infiltrink:

- Global: iilp://infilink/payments
- Explicit country scope: iilp://infilink/payments.ke
- Service path: iilp://infilink/payments.ke/api/v1

Names are case-insensitive and canonicalized to lowercase. The first path segment is the allocated name; an optional final two-letter suffix selects an ISO 3166-1 alpha-2 country scope. Additional path segments identify resources within that name. V1 uses ASCII labels of 1–63 characters containing letters, digits and hyphens; underscores, percent-encoding, query strings, fragments, empty segments, and dot-segments are rejected.

## Allocation and extension rules

1. If no country is explicitly selected, allocate in the global namespace. Do not infer a country from IP geolocation, DNS, SIM country, locale, or network provider.
2. If a registrant explicitly selects a country, allocate in that country's namespace and append its ISO alpha-2 suffix (for example, .ke).
3. Global and country-scoped names are separate identifiers. A country-scoped name does not reserve the same label globally or in another country.
4. A registry must enforce uniqueness on the complete canonical identifier and must reject reserved system labels.
5. Invalid or unsupported country suffixes are rejected; the resolver must not silently fall back to another country or to the global namespace.
6. A future suffix policy change requires a versioned protocol change and migration; it must not reinterpret existing names.

## Resolution and Internet interoperability

An IILP name is an identifier, not a DNS record, IP address, or guarantee that a browser/OS understands the iilp URI scheme. An IILP-aware client calls the authenticated resolver, verifies the registry record and its signature, then connects using an approved transport such as HTTPS, WSS, or mTLS federation.

The global Internet remains the underlying connectivity fabric. IILP does not replace or bypass DNS root operation, IP routing/BGP, carrier policy, firewalls, TLS validation, or national law. It can provide an independent signed service directory and routing policy above those systems. If the registry, identity proof, endpoint policy, or transport certificate cannot be verified, resolution fails closed.

## Required registry controls for the next milestone

- Ownership proof and operator/registrar verification before activation.
- Signed, versioned records with issuance time, expiry, key identifier, and revocation state.
- Immutable audit events for registration, transfer, renewal, suspension, and revocation.
- Explicit namespace scope and canonical-name uniqueness constraints.
- Resolver responses must not disclose physical endpoints to unauthorized callers.
- Endpoint allowlists, public-address checks, TLS hostname validation, replay protection, and mTLS for federation.
- Key rotation and recovery procedures; no registry signing key in source control.
- Resolver cache TTL bounded by record expiry and revocation policy.

## API contract target

The API provides authenticated partner registration, operator-controlled activation/suspension/retirement, partner resolution, renewal and signed lifecycle records. Ownership proof remains an operator verification step; transfer and registrar delegation are not yet implemented.


## Signed registry records (v1.1 implementation)

Global and country-scoped names under `iilp://infilink/` are published only after operator activation. Activation creates a canonical JSON record signed with Ed25519. Resolver responses include the signed payload, signature, key identifier and public key; clients must pin the published key through a trusted bootstrap channel. The gateway itself verifies records against its configured signing key before resolving them.

Configure `IILP_REGISTRY_SIGNING_PRIVATE_KEY` as base64-encoded 32-byte Ed25519 private key material in the protected runtime environment (never in Git). Configure a stable `IILP_REGISTRY_SIGNING_KEY_ID`. Without the key, activation, renewal and signed resolution of new-namespace names fail closed. Existing legacy logical addresses retain their previous resolution behavior during migration.

Registry records default to 90 days. Operators can renew for 1–365 days. Suspension and retirement publish signed lifecycle records; retired names are not reusable automatically. Key rotation requires a planned overlap/trust-anchor distribution procedure before changing the active key ID.


## Independent client verification and trust bootstrap (v1.2)

The gateway publishes the current signer public key at `GET /api/iilp/v1/registry/keys` for discovery, but that endpoint is not a trust root. A client MUST provision `IILP_REGISTRY_TRUSTED_PUBLIC_KEYS` through an independent authenticated channel as a JSON object mapping key IDs to base64-encoded 32-byte Ed25519 public keys. The client helper `registry_client.load_pinned_registry_keys` validates this keyring, and `registry_client.verify_signed_registry_record` independently verifies the canonical JSON signature, key ID, namespace syntax, active lifecycle status and validity window. The helper deliberately ignores the `public_key` supplied inside a resolver envelope; an unknown key ID or invalid signature fails closed.

For rotation, distribute and pin the next key ID/public key before changing the active signer. During the overlap period, clients retain both old and new key IDs in their pinned keyring. After all records have been renewed and clients have refreshed their trust configuration, retire the old key. Do not fetch and automatically trust a new key from the same resolver endpoint. Compromise recovery requires an out-of-band trust-store update and explicit revocation/rotation; there is no automatic trust-on-first-use.

The client verifier currently checks signature, key pin, canonical IILP name, status, issuance time and expiry. Resolver caching and distributed revocation propagation remain separate work; clients must not cache beyond the signed record expiry and should refresh before making security-sensitive connection decisions.

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]