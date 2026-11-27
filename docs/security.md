# Security baseline

- Generate high-entropy partner tokens per partner.
- Display tokens only at creation/rotation; persist secure hashes, not plaintext.
- Support immediate revocation and controlled rotation.
- Keep master keys and database credentials server-side and outside source control.
- Derive sender identity from authenticated credentials, never from the request body.
- Enforce partner status, scopes, allowed message types and destination allowlists.
- Scope every retrieval query to the authenticated partner.
- Validate timestamps against a bounded clock-skew window.
- Use request signing (for example HMAC-SHA256) where partner capabilities permit.
- Enforce unique message IDs, idempotency, payload limits and rate limits.
- Audit privileged actions without logging secrets or sensitive payloads.
- Apply TLS, request timeouts, safe error responses and encrypted backups.
- Test backup restoration and require security review before financial integrations.
