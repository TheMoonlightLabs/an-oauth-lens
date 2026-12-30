# OAuth Lens

A zero-dependency Cloudflare Worker security utility for auditing OAuth 2.0 / OIDC authorization URLs against **RFC 9700** best practices and generating WebCrypto **S256 PKCE** bundles.

## Endpoints
- `GET /` — Responsive dark/light web UI
- `GET /health` — Health check (`{"ok":true}`)
- `POST /api/audit` — Audits an OAuth 2.0 / OIDC authorization URL (`{"url":"https://..."}`)
- `POST /api/pkce` — Generates cryptographic `code_verifier`, `code_challenge` (`S256`), `state`, and `nonce`

## Security Checks
- HTTPS transport enforcement on authorization and redirect endpoints
- Deprecated Implicit Grant (`response_type=token`) detection
- PKCE `S256` presence and 43-char base64url digest validation
- CSRF `state` and OIDC `nonce` hygiene
- `redirect_uri` fragment, traversal, and query-param checks