# WebShield

![Python](https://img.shields.io/badge/Python-3.15%2B-555555) ![Type](https://img.shields.io/badge/Type-FastAPI-555555) ![Version](https://img.shields.io/badge/Version-1.0.0-555555)

An educational FastAPI middleware layer for defensive web application monitoring and request filtering. Developed by [wqzx0](https://github.com/wqzx0).

## Features

- Global and route-specific rate limits and temporary IP blocking
- Request size and method restrictions; allowlists and blocklists
- Heuristic suspicious-request scoring and configurable security headers
- SQLite event logs and token-protected admin statistics

## Quick start

Recommended interpreter: Python 3.15.3 (`.python-version`).

Requires Python 3.15+ and the listed dependencies.

```bash
git clone https://github.com/wqzx0/webshield.git
cd webshield
python -m venv .venv
# Activate .venv, then:
python -m pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

Open `http://127.0.0.1:8000/` or `/api/status`. Configure `config.py` and environment variables before deployment. For admin statistics, set `WEBSHIELD_ADMIN_TOKEN` and send it as `X-WebShield-Admin-Token` to `/_webshield/stats`.

## Limitations and responsible use

For educational and authorized defensive use only. This is a focused utility, not a replacement for a comprehensive security review. This is not a complete WAF. Pattern matching can miss attacks or block legitimate requests; rate limits are process-local. Configure trusted proxy headers carefully.

[MIT License](LICENSE)
