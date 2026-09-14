# WebShield

WebShield is a lightweight defensive website protection layer written in Python with FastAPI.

School Purpose Only.

Only deploy WebShield on websites and systems you own or have explicit authorization to administer.

## Overview

WebShield is an educational middleware-style protection layer for local and self-hosted web applications. It checks incoming requests, applies rate limits, adds security headers, logs security events, and exposes local admin statistics.

WebShield is an educational lightweight defensive layer and is not a replacement for Cloudflare, AWS WAF, nginx security configuration, secure application code, or a professional Web Application Firewall.

## Features

- FastAPI application protected by middleware
- Global and route-specific rate limiting
- Temporary IP blocking for repeated suspicious behavior
- Manual allowlist and blocklist support
- Request body size limits
- HTTP method restrictions
- Suspicious request scoring
- Basic path traversal indicators
- Basic XSS-like indicators
- Basic SQL-injection-like indicators
- Basic bot and User-Agent checks
- Configurable security headers
- Structured SQLite security event logging
- Admin statistics endpoint protected by an environment token

## Installation

Clone the repository:

```bash
git clone https://github.com/LayerByte/webshield.git
cd webshield
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows:

```bash
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Configuration

Copy the example environment file:

```bash
copy .env.example .env
```

Set an admin token:

```text
WEBSHIELD_ADMIN_TOKEN=replace-with-a-long-random-value
```

Main settings are in `config.py`.

Important options:

- `rate_limit_requests`
- `rate_limit_window_seconds`
- `route_rate_limits`
- `violation_threshold`
- `temporary_block_seconds`
- `max_request_size`
- `allowed_methods`
- `allowlist`
- `blocklist`
- `suspicious_threshold`
- `high_risk_threshold`
- `admin_stats_path`
- `database_path`

## Running WebShield

Start the application:

```bash
uvicorn main:app --reload
```

Open:

```text
http://127.0.0.1:8000/
```

Health-style endpoint:

```text
http://127.0.0.1:8000/api/status
```

## Protecting an Application

The project is structured so the middleware can be reused with another FastAPI application.

Example:

```python
from fastapi import FastAPI

from config import WebShieldConfig
from middleware.request_filter import WebShieldMiddleware
from middleware.security_headers import SecurityHeadersMiddleware

app = FastAPI()
config = WebShieldConfig()

app.add_middleware(WebShieldMiddleware, config=config)
app.add_middleware(SecurityHeadersMiddleware, config=config)
```

For production reverse proxy usage, place WebShield behind a trusted proxy and configure proxy headers carefully.

## Rate Limiting

WebShield tracks requests per client IP address using an async-safe in-memory sliding window.

Default global rate limit:

```text
100 requests per 60 seconds
```

Route-specific limits can be configured in `config.py`.

When a client exceeds the limit, WebShield returns:

```text
429 Too Many Requests
```

The response includes a `Retry-After` header.

## Request Filtering

WebShield inspects the URL path, query string, selected headers, JSON values, and form values where practical.

Risk scoring:

```text
0-2 = normal
3-5 = suspicious
6+  = high risk
```

Detection is intentionally conservative and educational. Pattern detection can produce false positives and false negatives.

The correct defense against SQL injection is parameterized queries / prepared statements. WebShield pattern detection is not a replacement for secure database code.

For XSS-like input, proper output encoding, sanitization, and Content Security Policy remain required.

## Temporary Blocking

Repeated suspicious behavior can create a temporary block.

Default behavior:

```text
5 violations within 60 seconds creates a 10 minute temporary block
```

Expired blocks are removed automatically.

Allowlisted IPs are not automatically blocked by detection rules.

## Security Headers

WebShield can add:

- `Content-Security-Policy`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`
- `Strict-Transport-Security`
- `X-Frame-Options`

HSTS is disabled by default for local HTTP development. Enable it only when serving over HTTPS.

## Security Event Logging

WebShield stores structured events in `webshield.db`.

Logged fields include:

- Timestamp
- IP address
- Method
- Path
- Status code
- User-Agent
- Risk score
- Detection reason
- Block action
- Response time

WebShield does not log passwords, authentication tokens, API keys, authorization headers, session cookies, or full sensitive request bodies.

## Admin Statistics

Admin statistics are available at:

```text
/_webshield/stats
```

Send the token using:

```text
X-WebShield-Admin-Token: your-token
```

The token is loaded from:

```text
WEBSHIELD_ADMIN_TOKEN
```

Never hardcode this token in source code.

## Security Limitations

- WebShield is not a complete WAF.
- Regex and pattern checks cannot reliably detect every attack.
- User-Agent checks are easy to spoof.
- In-memory rate limits reset when the process restarts.
- SQLite is suitable for local logging, not high-volume distributed production logging.
- Real applications still need secure authentication, authorization, validation, output encoding, CSRF protection, dependency updates, and secure database code.

## Production Deployment

For production, use HTTPS, a real reverse proxy, secure application code, strong authentication, centralized logs, and a professional security review.

If WebShield runs behind a proxy, only trust forwarded headers from infrastructure you control.

Optional Redis support may be added for distributed rate limiting, but this project works without Redis.

## Privacy

WebShield logs request metadata for defensive review. It avoids sensitive headers and full request bodies. Review your local privacy and logging requirements before deployment.

## Disclaimer

This project is for defensive learning, school assignments, and authorized administration only. Do not use it for exploitation, evasion, credential theft, malware, phishing, brute-force attacks, DDoS activity, or unauthorized access.

## License

Released under the MIT License.
