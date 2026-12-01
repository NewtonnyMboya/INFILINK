# IILP Logical Addressing 1.0

**Status:** Proposed logical addressing profile  
**Version:** 1.0.0  
**Applies to:** IILP service discovery and destination registration.

## 1. Design goals

IILP addresses name logical services independently of their current hosting provider, IP address, region, or physical network. Addresses are identifiers, not routing instructions. Resolution is performed by a trusted registry and gateway policy; a client-provided address MUST never be treated as an arbitrary URL to fetch.

## 2. URI form

The proposed human-readable URI form is:

```text
iilp://<network>/<service>/<resource>
```

Examples (illustrative identifiers only; not live registered addresses):

```text
iilp://infilink.global/identity/lookup

iilp://kenya.infilink.global/business/payments

iilp://partner-042.infilink.global/notifications/events
```

The URI scheme is a proposed application identifier. It is not currently a registered IANA scheme and does not imply that operating systems, browsers, DNS resolvers, or routers can natively route `iilp://` traffic.

## 3. Syntax and canonicalization

- Scheme MUST be lowercase `iilp`.
- Network and service labels MUST be lowercase ASCII labels, separated by dots where applicable.
- A label MUST contain 1–63 characters, begin and end with an ASCII letter or digit, and contain only ASCII letters, digits, and hyphens.
- Resource path segments MUST be UTF-8 percent-encoded when they contain characters outside the unreserved URI set.
- Empty path segments, dot segments (`.` and `..`), user-info, ports, query strings, and fragments MUST be rejected in the canonical service identifier profile.
- Canonical comparisons MUST be case-insensitive for the scheme and network/service labels and byte-exact after path normalization for resource segments.
- Implementations MUST reject malformed percent-encoding and MUST NOT decode a path segment more than once.

## 4. Registry model

A registry record SHOULD contain:

- canonical logical address;
- globally unique immutable service identifier;
- owning organization/partner identifier;
- service type and supported IILP major versions;
- public signing-key or certificate references (never private key material);
- approved gateway identity or federation peers;
- operational state (`pending`, `active`, `suspended`, `retired`);
- creation, update, expiry, and verification timestamps.

Registration MUST require authenticated administrative or delegated authority. A service MUST NOT become resolvable until ownership and endpoint control are verified. Registry changes MUST be audited. Suspended or retired services MUST fail closed.

## 5. Resolution model

The resolver maps a logical address to a registered service record and an approved gateway route. It MUST return only active, authorized records. The resolver MUST NOT accept client-supplied network endpoints as overrides.

Resolution responses SHOULD include a registry record version, supported protocol versions, service identity, selected gateway identity, expiry/TTL, and a cryptographic verification reference. Cache entries MUST expire and MUST be invalidated when a service is suspended or its route is revoked.

The physical HTTPS endpoint remains deployment configuration, protected by exact-host allowlists, public-address validation, TLS hostname verification, redirect rejection, and bounded timeouts. Logical addressing MUST NOT weaken those controls.

## 6. Namespace governance

The INFILINK network operator controls the `infilink.global` namespace only after obtaining the relevant domain rights. Country and partner subdomains require documented delegation and ownership checks. Names MUST NOT be issued in a way that implies government, bank, or third-party endorsement without authorization.

A future decentralized or multi-operator registry requires a separately specified consensus, conflict-resolution, revocation, and trust model. IILP 1.0 does not claim decentralized naming or global uniqueness outside its governed registry.

## 7. Initial implementation boundary

The first implementation SHOULD store canonical logical addresses as registry metadata and resolve them to opaque destination keys already enforced by the gateway's partner destination policy. It MUST NOT introduce arbitrary URL routing. DNS publication, public resolver infrastructure, native `iilp://` handling, and cross-operator federation are later milestones requiring separate security and operational review.
