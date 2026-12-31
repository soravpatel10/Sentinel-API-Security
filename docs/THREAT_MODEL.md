# Sentinel MVP — Threat Model

## Assets
- Availability of the demo API
- Integrity of API requests handled by the demo
- Security event metadata

## Trust boundaries
- Untrusted HTTP clients -> FastAPI middleware
- Middleware -> detection engine and event store
- Dashboard endpoints -> event metadata

## Threats covered in this MVP
- Common SQL injection-shaped request strings
- Common reflected/stored XSS-shaped request strings
- Basic path traversal patterns
- Basic request flooding from a single client IP
- Requests using common scanner user-agent strings

## Limitations
- Pattern matching is not semantic analysis and is bypassable.
- In-memory rate limiting is not distributed and is not robust behind proxies.
- No authentication is implemented on dashboard endpoints.
- Request body inspection is intentionally basic and should be bounded in production.
- No TLS termination, secrets management, or persistent audit storage is included.

## Next security improvements
- Add request-size limits and safe body buffering.
- Add trusted-proxy configuration before using forwarded client IPs.
- Persist events with retention controls and redact sensitive values.
- Protect dashboard endpoints with authentication and RBAC.
- Add structured tests for false positives and evasions.
