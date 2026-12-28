# Perimeter & Reliability API (v1)

Deterministic, zero-Playwright, zero-LLM-cost **FastAPI + Redis** security and backend reliability microservice ready for **Render** deployment and **RapidAPI Gateway** monetization.

## Features & Endpoints

All endpoints return the standardized envelope:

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
| `/health` | `GET` | Liveness + Redis status (`connected` \| `degraded` \| `disabled`) | Not cached |
| `/v1/url/ssrf-check` | `POST` | Scheme/IP-obfuscation/DNS/CIDR/cloud-metadata & hop-by-hop redirect SSRF validation | `300s` |
| `/v1/url/headers-audit` | `POST` | SSRF-guarded HTTP security headers (`HSTS`, `CSP`, `XFO`, `XCTO`, `Referrer-Policy`, `Permissions-Policy`, CORS) & TLS expiry/issuer grading (`A`–`F`) | `900s` |
| `/v1/email/risk` | `POST` | RFC syntax, Gmail/subaddress canonicalization, provider typo suggestions, local disposable blocklist, free/role tagging, cached DNS MX, best-effort RDAP age | `3600s` |
| `/v1/domain/auth-posture` | `POST` | SPF with RFC 7208 recursive 10-lookup counter & cycle protection, DMARC policy/reporting flags, DKIM selector probes, MX count, RDAP age/registrar | `1800s` |
| `/v1/webhook/verify` | `POST` | Stateless constant-time HMAC verification (`hmac-sha256`, `hmac-sha512`, `stripe`, `github`) with replay-window enforcement (never logs secrets or full signatures) | Not cached |

## Architecture

```text
app/
├── main.py                      # FastAPI factory, lifespan, standardized error handlers
├── config.py                    # Typed Pydantic v2 Settings
├── logging_config.py            # Structured JSON logging + secret redaction
├── cache/
│   └── redis_client.py          # Async Redis / Upstash client with fail-open fallback
├── data/
│   └── disposable_domains.json  # Versioned offline burner-domain blocklist
├── middleware/
│   ├── request_guard.py         # request_id, max body bytes, JSON nesting depth DoS guard
│   └── proxy_secret.py          # Constant-time X-RapidAPI-Proxy-Secret enforcement
├── routers/
│   ├── url.py
│   ├── email.py
│   ├── domain.py
│   └── webhook.py
├── schemas/
│   ├── common.py
│   ├── url.py
│   ├── email.py
│   ├── domain.py
│   └── webhook.py
└── services/
    ├── ssrf.py
    ├── headers.py
    ├── email_risk.py
    ├── dns_auth.py
    ├── rdap.py
    └── webhook_verify.py
```

## Local Development

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements-dev.txt
cp .env.example .env
uvicorn app.main:app --reload --port 8000
```

Run the test suite:

```bash
pytest
```

## Render Deployment

1. Push this repository to GitHub/GitLab and create a **Blueprint** or **Web Service** on Render using [`render.yaml`](render.yaml) (or Dockerfile directly).
2. If deploying natively without Docker on Render, set:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips='*'`
3. Configure environment variables in Render Dashboard:
   - `APP_ENV=production`
   - `ALLOW_DEV_BYPASS=false`
   - `ENABLE_DOCS=false` (set `true` on staging if you want `/docs` and `/openapi.json` exposed)
   - `RAPIDAPI_PROXY_SECRET=<your-rapidapi-proxy-secret>`
   - `REDIS_URL=rediss://default:<password>@<upstash-host>:6379` (Upstash or Render Key Value; optional — the service degrades cleanly if unreachable)

## RapidAPI Gateway Setup

1. In **RapidAPI Studio**, create a new API and set the **Base URL** to your Render service URL (e.g., `https://perimeter-reliability-api.onrender.com`).
2. Under **Gateway -> Firewall / Security**, copy the generated **X-RapidAPI-Proxy-Secret** value and set it as `RAPIDAPI_PROXY_SECRET` in Render.
3. RapidAPI automatically injects `X-RapidAPI-Proxy-Secret` on every proxied request. Direct public requests missing the header receive `401 MISSING_PROXY_SECRET`; invalid values receive `403 INVALID_PROXY_SECRET`.
4. Import `/openapi.json` (temporarily enable `ENABLE_DOCS=true` on staging or generate locally) into RapidAPI Studio to register all 5 POST endpoints.

## Example `curl` Calls

Set your base URL and secret:

```bash
export API_URL="http://localhost:8000"
export PROXY_SECRET="change-me-in-production"
```

### 1. Health Check

```bash
curl -s "$API_URL/health"
```

### 2. SSRF Check (`POST /v1/url/ssrf-check`)

```bash
curl -s -X POST "$API_URL/v1/url/ssrf-check" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{
    "url": "http://169.254.169.254/latest/meta-data/",
    "follow_redirects": false,
    "max_hops": 3
  }'
```

### 3. Security Headers & TLS Audit (`POST /v1/url/headers-audit`)

```bash
curl -s -X POST "$API_URL/v1/url/headers-audit" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{
    "url": "https://example.com"
  }'
```

### 4. Email Risk Scoring (`POST /v1/email/risk`)

```bash
curl -s -X POST "$API_URL/v1/email/risk" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{
    "email": "Jane.Doe+signup@gmial.com",
    "include_rdap": true
  }'
```

### 5. Domain Authentication Posture (`POST /v1/domain/auth-posture`)

```bash
curl -s -X POST "$API_URL/v1/domain/auth-posture" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{
    "domain": "https://example.com/login",
    "selectors": ["default", "google", "selector1", "selector2"],
    "include_rdap": true
  }'
```

### 6. Webhook Signature Verification (`POST /v1/webhook/verify`)

```bash
# GitHub HMAC-SHA256 example
curl -s -X POST "$API_URL/v1/webhook/verify" \
  -H "Content-Type: application/json" \
  -H "X-RapidAPI-Proxy-Secret: $PROXY_SECRET" \
  -d '{
    "payload": "{\"event\":\"push\"}",
    "signature": "sha256=<hex_digest>",
    "secret": "whsec_example",
    "scheme": "github",
    "tolerance_seconds": 300
  }'
```
