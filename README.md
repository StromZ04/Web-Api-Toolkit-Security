# PentestKit — Security Scanner Web App

Real-time web application & API security scanner with live dashboard and professional PDF reports.

## Setup

```bash
# 1. Create virtual environment (recommended)
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux / macOS

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

Open http://localhost:5000 in your browser.

## Usage

1. Enter a target URL (e.g. `https://target.example.com`)
2. Click **Scan** — results stream in real time
3. When complete, click **Download PDF Report** for the full pentest report

## Project Structure

```
scanner_app/
├── app.py              ← Flask app (routes, SSE, scan orchestration)
├── pdf_report.py       ← Professional PDF generator (fpdf2)
├── payloads.py         ← All attack payloads
├── requirements.txt
├── reports/            ← Generated PDFs (auto-created)
├── templates/
│   └── index.html      ← Web dashboard
└── tests/
    ├── __init__.py
    ├── utils.py         ← Shared HTTP helpers
    ├── test_http_methods.py
    ├── test_sqli.py
    ├── test_xss.py
    ├── test_auth.py
    ├── test_lfi.py
    ├── test_headers.py
    └── test_api.py      ← OWASP API Top 10 tests
```

## Test Coverage

| Module | Tests |
|--------|-------|
| HTTP Methods | TRACE/DEBUG/TRACK, CORS, security headers, cookies |
| SQL Injection | Error-based, boolean-based blind, time-based blind |
| XSS | Reflected, stored-probe, DOM-based sink analysis |
| Authentication | Default credentials, JWT none-alg, sensitive paths, rate limiting |
| Path Traversal | LFI via URL params and form fields |
| Header Injection | Open redirect, CRLF, Host header, HSTS |
| API Security | BOLA/IDOR, broken auth, mass assignment, excessive data exposure, GraphQL, verb tampering, rate limiting |

## Legal Notice

Only use against systems you own or have explicit written authorisation to test.
Unauthorised scanning is illegal.
