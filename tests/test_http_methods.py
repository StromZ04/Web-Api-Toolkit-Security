"""
tests/test_http_methods.py — HTTP Methods, CORS, Security Headers, Cookies
Precision improvements:
  - TRACE confirmed by checking response body mirrors request
  - CORS: tests multiple origin patterns (null, subdomain, prefix/suffix bypass)
  - Security headers: checks header value quality, not just presence
  - Cookies: checks SameSite value is Strict/Lax (not just present)
"""

import re
import urllib3
import requests
from colorama import Fore

from payloads import HTTP_METHODS
from .utils import (
    safe_request, safe_get, get_base_url,
    make_result, print_vuln, print_safe, print_info,
    check_security_headers, DEFAULT_HEADERS,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DANGEROUS_METHODS = {"TRACE", "TRACK", "DEBUG"}

LEAKY_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version",
    "X-AspNetMvc-Version", "X-Generator", "X-Runtime",
    "X-Version", "X-Drupal-Cache", "X-Varnish",
]

HEADER_FIXES = {
    "X-Content-Type-Options":    "Add: X-Content-Type-Options: nosniff",
    "X-Frame-Options":           "Add: X-Frame-Options: DENY  (or use CSP frame-ancestors)",
    "Content-Security-Policy":   "Implement a strict CSP: default-src 'self'; script-src 'self'; object-src 'none'",
    "Strict-Transport-Security": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    "Referrer-Policy":           "Add: Referrer-Policy: strict-origin-when-cross-origin",
    "Permissions-Policy":        "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
}

# CORS origin variants to test
def _cors_origins(target_url):
    from urllib.parse import urlparse
    p = urlparse(target_url)
    host = p.netloc
    scheme = p.scheme
    return [
        "https://evil-pentest-attacker.com",                # arbitrary external
        "null",                                              # null origin (sandboxed iframe)
        f"{scheme}://evil{host}",                           # prefix match bypass
        f"{scheme}://{host}.evil-pentest-attacker.com",     # suffix match bypass
        f"{scheme}://evil-pentest-attacker.com.{host}",     # subdomain bypass
    ]


def _test_methods(url, results):
    print_info(f"Testing {len(HTTP_METHODS)} HTTP methods")
    for method in HTTP_METHODS:
        r = safe_request(method, url)
        if r is None:
            continue

        if method in DANGEROUS_METHODS and r.status_code in (200, 201, 204):
            # For TRACE: confirm the request is echoed back
            confirmed = True
            if method == "TRACE":
                confirmed = "TRACE" in r.text or "Via" in r.text or r.text.strip().startswith("TRACE")

            if confirmed:
                print_vuln(f"Dangerous method {method} accepted (HTTP {r.status_code})")
                results.append(make_result(
                    test_name=f"Dangerous HTTP Method: {method}",
                    url=url, status="vulnerable", severity="high",
                    detail=f"Server accepts {method} requests — enables cross-site tracing and XST attacks",
                    evidence=f"HTTP {r.status_code} to {method} request | body: {r.text[:80]}",
                    fix=(
                        f"Disable {method} in your web server:\n"
                        "  Apache: TraceEnable off\n"
                        "  Nginx: if ($request_method = TRACE) { return 405; }\n"
                        "  IIS: Disable via Request Filtering"
                    ),
                    category="HTTP Methods",
                ))

        elif method == "OPTIONS" and r.status_code in (200, 204):
            allow = r.headers.get("Allow", "") + r.headers.get("Public", "")
            bad_in_allow = [m for m in DANGEROUS_METHODS if m in allow]
            if bad_in_allow:
                print_vuln(f"OPTIONS reveals dangerous methods: {bad_in_allow}")
                results.append(make_result(
                    test_name="Dangerous Methods in Allow Header",
                    url=url, status="vulnerable", severity="medium",
                    detail=f"OPTIONS response advertises dangerous methods: {bad_in_allow}",
                    evidence=f"Allow: {allow}",
                    fix="Remove dangerous methods from Allow header and disable them server-side.",
                    category="HTTP Methods",
                ))


def _test_cors(url, results):
    print_info(f"Testing CORS policy with {len(_cors_origins(url))} origin variants")
    vulnerable_found = False

    for evil_origin in _cors_origins(url):
        try:
            r = requests.get(url, headers={**DEFAULT_HEADERS, "Origin": evil_origin},
                             timeout=10, verify=False, allow_redirects=True)
        except Exception:
            continue

        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower().strip()
        has_creds = acac == "true"

        if acao == "*" and has_creds:
            # Technically browsers block this, but still a misconfiguration
            print_vuln("CORS: wildcard + credentials (browser will block but misconfigured)")
            results.append(make_result(
                test_name="CORS: Wildcard + Credentials",
                url=url, status="vulnerable", severity="critical",
                detail="ACAO:* combined with ACAC:true — browsers block this but server is misconfigured",
                evidence=f"ACAO: {acao} | ACAC: {acac}",
                fix="Never combine wildcard ACAO with Allow-Credentials. Use explicit origin allowlist.",
                category="CORS",
            ))
            vulnerable_found = True
            break

        elif acao == evil_origin:
            sev = "critical" if has_creds else "high"
            print_vuln(f"CORS reflects arbitrary origin: {evil_origin} (creds={has_creds})")
            results.append(make_result(
                test_name="CORS: Arbitrary Origin Reflected",
                url=url, status="vulnerable", severity=sev,
                detail=(
                    f"Server reflects arbitrary origin '{evil_origin}' in ACAO header"
                    + (" WITH credentials — full cross-origin data theft possible" if has_creds else "")
                ),
                evidence=f"Origin: {evil_origin} → ACAO: {acao} | ACAC: {acac}",
                fix=(
                    "1. Validate Origin against a strict server-side allowlist.\n"
                    "2. Never reflect the incoming Origin header verbatim.\n"
                    "3. Only set ACAC:true when ACAO is a specific trusted origin.\n"
                    "4. Audit all API endpoints for CORS configuration."
                ),
                category="CORS",
            ))
            vulnerable_found = True
            break

    if not vulnerable_found:
        # Check for wildcard-only (informational if no sensitive data)
        try:
            r0 = requests.get(url, headers={**DEFAULT_HEADERS, "Origin": "https://example.com"},
                              timeout=8, verify=False, allow_redirects=True)
            acao0 = r0.headers.get("Access-Control-Allow-Origin", "")
            if acao0 == "*":
                print_info("CORS wildcard (*) — informational (only a risk if sensitive data returned)")
                results.append(make_result(
                    test_name="CORS: Wildcard Origin",
                    url=url, status="info", severity="info",
                    detail="ACAO:* allows any browser origin — only a risk on authenticated/sensitive endpoints",
                    evidence="Access-Control-Allow-Origin: *",
                    fix="If this endpoint returns sensitive data, restrict to explicit origin allowlist.",
                    category="CORS",
                ))
            else:
                print_safe("CORS policy is restrictive")
        except Exception:
            pass


def _test_security_headers(url, results):
    print_info("Testing security headers")
    r = safe_get(url, allow_redirects=True)
    if not r or r.status_code != 200:
        return

    missing = check_security_headers(r)
    for h in missing:
        print_vuln(f"Missing header: {h}")
        results.append(make_result(
            test_name=f"Missing Security Header: {h}",
            url=url, status="exposed", severity="medium",
            detail=f"Response does not include the '{h}' security header",
            fix=HEADER_FIXES.get(h, f"Add the {h} header to all responses."),
            category="Security Headers",
        ))

    # Check quality of present headers
    csp = r.headers.get("Content-Security-Policy", "")
    if csp and "unsafe-inline" in csp and "script-src" in csp:
        print_vuln("CSP present but allows 'unsafe-inline' for scripts")
        results.append(make_result(
            test_name="Weak Content-Security-Policy",
            url=url, status="exposed", severity="medium",
            detail="CSP header is present but allows 'unsafe-inline' for scripts, negating XSS protection",
            evidence=f"Content-Security-Policy: {csp[:120]}",
            fix="Remove 'unsafe-inline' from script-src. Use nonces or hashes instead.",
            category="Security Headers",
        ))

    xcto = r.headers.get("X-Content-Type-Options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        print_vuln(f"X-Content-Type-Options has incorrect value: {xcto}")
        results.append(make_result(
            test_name="Incorrect X-Content-Type-Options Value",
            url=url, status="exposed", severity="low",
            detail=f"X-Content-Type-Options value '{xcto}' is invalid — must be 'nosniff'",
            evidence=f"X-Content-Type-Options: {xcto}",
            fix="Set: X-Content-Type-Options: nosniff",
            category="Security Headers",
        ))

    for h in LEAKY_HEADERS:
        val = r.headers.get(h)
        if val:
            print_vuln(f"Info disclosure: {h}: {val}")
            results.append(make_result(
                test_name=f"Server Information Disclosure: {h}",
                url=url, status="exposed", severity="low",
                detail=f"Header '{h}' reveals server technology: {val}",
                evidence=f"{h}: {val}",
                fix=(
                    "Remove or mask this header:\n"
                    "  Apache: ServerTokens Prod\n"
                    "  Nginx: server_tokens off\n"
                    "  IIS: Remove via URL Rewrite / web.config\n"
                    "  Express: app.disable('x-powered-by')"
                ),
                category="Information Disclosure",
            ))

    if not missing:
        print_safe("All recommended security headers present")


def _test_cookies(url, results):
    print_info("Testing cookie security flags")
    r = safe_get(url, allow_redirects=True)
    if not r:
        return
    if not r.cookies:
        print_info("No cookies set on this response")
        return

    for cookie in r.cookies:
        issues = []
        # Secure flag
        if not cookie.secure:
            issues.append("missing Secure flag (cookie sent over HTTP)")
        # HttpOnly
        if not cookie.has_nonstandard_attr("HttpOnly"):
            issues.append("missing HttpOnly flag (accessible via JavaScript)")
        # SameSite
        samesite = (cookie.get_nonstandard_attr("SameSite") or "").strip().lower()
        if not samesite:
            issues.append("missing SameSite attribute (CSRF risk)")
        elif samesite == "none" and not cookie.secure:
            issues.append("SameSite=None requires Secure flag")
        elif samesite not in ("strict", "lax", "none"):
            issues.append(f"invalid SameSite value: '{samesite}'")

        # Check if it looks like a session cookie by name
        is_session = any(k in cookie.name.lower() for k in
                         ("session", "sess", "auth", "token", "jwt", "sid", "id"))
        sev = "high" if (is_session and issues) else "medium" if issues else None
        if issues:
            print_vuln(f"Insecure cookie '{cookie.name}': {', '.join(issues)}")
            results.append(make_result(
                test_name=f"Insecure Cookie: {cookie.name}",
                url=url, status="exposed", severity=sev,
                detail=f"Cookie '{cookie.name}' has security issues: {', '.join(issues)}",
                evidence=f"Cookie: {cookie.name}={cookie.value[:20]}...",
                fix=(
                    "Set all session cookies with:\n"
                    "  Set-Cookie: name=value; Secure; HttpOnly; SameSite=Strict\n"
                    "For cross-site cookies: SameSite=None; Secure"
                ),
                category="Cookie Security",
            ))
        else:
            print_safe(f"Cookie '{cookie.name}' — all security flags present")


def run(target_url):
    print(Fore.CYAN + "\n[►] HTTP Methods & Header Tests")
    results = []
    _test_methods(target_url, results)
    _test_cors(target_url, results)
    _test_security_headers(target_url, results)
    _test_cookies(target_url, results)
    return results
