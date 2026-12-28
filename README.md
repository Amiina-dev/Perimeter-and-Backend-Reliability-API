# Perimeter & Reliability API (v1.1)

Deterministic, zero-Playwright, zero-LLM-cost **FastAPI + Redis** security and backend reliability microservice ready for **Render** deployment and **RapidAPI Gateway** monetization.

## Features & Endpoints

All responses (success **and** 4xx/5xx errors) share the standardized envelope:

```json
{
  "ok": true,
  "request_id": "2c8a2a98-6cf4-4fb6-8cf2-0a40f8d9c4b0",
  "cached": false,
  "cache_ttl_seconds": 300,
  "data": {},
  "warnings": []
}
```

| Endpoint | Method | Description | Default Cache TTL |
| --- | --- | --- | --- |
| `/health` | `GET` | Liveness + Redis status (`connected` \| `degraded` \| `disabled`; minimal unauthenticated payload, full metadata when authenticated) | Not cached |
| `/v1/url/ssrf-check` | `POST` | Scheme/port/IDNA/IP-obfuscation/DNS/CIDR/cloud-metadata & IP-pinned hop-by-hop redirect SSRF validation | `300s` |
| `/v1/url/headers-audit` | `POST` | SSRF-guarded, IP-pinned HTTP security headers (`HSTS`, `CSP`, `XFO`, `XCTO`, `Referrer-Policy`, `Permissions-Policy`, CORS, multi-header detection) & TLS expiry/issuer grading (`A`–`F`, including expired/untrusted cert inspection) | `900s` |
| `/v1/email/risk` | `POST` | RFC/SMTPUTF8 syntax, provider-scoped subaddress canonicalization, MX/RDAP-aware typo suggestions, local disposable blocklist, free/role tagging, three-state cached DNS MX, streaming PSL-aware RDAP age | `3600s` |
| `/v1/domain/auth-posture` | `POST` | Concurrent SPF (RFC 7208 10-lookup, void-lookup, macro, `all`-stop & `redirect=` propagation), DMARC (RFC 7489 policy validation, multi-record check & org-domain fallback), DKIM selector probes, MX count, RDAP age/registrar | `1800s` |
| `/v1/webhook/verify` | `POST` | Stateless constant-time UTF-8 byte HMAC verification (`hmac-sha256`, `hmac-sha512`, `stripe`, `github`), optional `signed_payload_template`, replay-window enforcement & warnings (never logs secrets or full signatures) | Not cached |

## Security & Architecture Notes

- **Middleware order:** `RequestIdMiddleware` (outermost, server-generated UUID4 + `X-Client-Request-ID` capture) -> `ProxySecretMiddleware` (constant-time raw-byte comparison before body buffering; only `/health` and enabled docs routes are public) -> `BodyGuardMiddleware` (enforces `application/json` / `+json` Content-Type, 256 KB max body, and non-recursive JSON depth guard).
- **CORS:** Intentionally omitted because this API is a server-to-server backend behind RapidAPI Gateway (browsers never call the Render origin directly).
- **DNS-Rebinding Defense:** Both `/v1/url/ssrf-check` and `/v1/url/headers-audit` pin outbound HTTP and TLS connections directly to a DNS-validated IP while setting `Host` and TLS `sni_hostname` to the original hostname, and disable environment proxy/netrc resolution (`trust_env=False`).
- **Fail-Open Cache with Circuit Breaker:** Redis uses 0.5 s timeouts and a 30 s circuit breaker; schema-versioned keys (`perimeter:v2:...`) prevent stale shapes across deploys, and transient DNS/RDAP errors (`degraded=True`) are never cached.

## Local Development

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements-dev.txt
cp .env.example .env
uvicorn app.main:create_app --factory --reload --port 8000
```

Run tests:

```bash
pytest -v
```

Export OpenAPI schema for RapidAPI import (without enabling `/docs` in production):

```bash
python scripts/export_openapi.py -o openapi.json
```

Refresh the offline Public Suffix List snapshot (ICANN section only):

```bash
python scripts/update_psl.py
```

## Render Deployment & RapidAPI Gateway Setup

1. Deploy with [`render.yaml`](render.yaml) (defines `perimeter-reliability-api` for production with `ENABLE_DOCS=false`, and `perimeter-reliability-api-staging` with `ENABLE_DOCS=true`).
2. Startup fails fast outside local dev (`local` / `dev` / `development`) if `RAPIDAPI_PROXY_SECRET` is missing or shorter than 16 characters, or if `ALLOW_DEV_BYPASS=true` is set.
3. In **RapidAPI Studio**, set the **Base URL** to your Render URL, copy the generated **X-RapidAPI-Proxy-Secret** into Render's `RAPIDAPI_PROXY_SECRET` env var, and import `openapi.json` (generated via `scripts/export_openapi.py`).

## Example `curl` Calls

```bash
export API_URL="http://localhost:8000"
export PROXY_SECRET="change-me-in-production-min16"

# Health check (redacted when unauthenticated; full metadata with secret)
curl -s "$API_URL/health"

# SSRF check
curl -s -X POST "$API_URL/v1/url/ssrf-check" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{"url": "http://169.254.169.254/latest/meta-data/", "follow_redirects": false, "max_hops": 3}'

# Security headers & TLS audit
curl -s -X POST "$API_URL/v1/url/headers-audit" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{"url": "https://example.com"}'

# Email risk scoring
curl -s -X POST "$API_URL/v1/email/risk" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{"email": "Jane.Doe+signup@gmail.com", "include_rdap": true}'

# Domain authentication posture
curl -s -X POST "$API_URL/v1/domain/auth-posture" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{"domain": "https://example.com/login", "selectors": ["default", "google", "selector1", "selector2"], "include_rdap": true}'

# Webhook verification (GitHub)
curl -s -X POST "$API_URL/v1/webhook/verify" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{"payload": "{\"event\":\"push\"}", "signature": "sha256=<hex_digest>", "secret": "whsec_example", "scheme": "github", "tolerance_seconds": 300}'
```
