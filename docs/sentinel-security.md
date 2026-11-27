# Sentinel Security Baseline

- Keep secrets in a managed secret store or protected runtime environment; never commit them.
- Generate separate random keys per partner/service and define rotation and revocation.
- Require TLS at the public edge and use firewall allowlists where practical.
- Synchronize clocks; signed requests are rejected outside a bounded timestamp window.
- Compare MACs using constant-time comparison.
- Enforce request-size limits and rate limits at the reverse proxy.
- Do not expose metrics publicly without authentication/network restrictions.
- Restrict audit-file permissions and ship logs to durable centralized storage in production.
- Define event retention, operator access and incident escalation before launch.
- Treat source IP as telemetry, not identity; proxies must be configured carefully before trusting forwarded IP headers.
