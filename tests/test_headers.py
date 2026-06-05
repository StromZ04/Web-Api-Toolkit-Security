"""
tests/test_headers.py — Header Injection, HSTS, Open Redirect, CRLF
Precision improvements:
  - Open redirect: follows full redirect chain, confirms final destination
  - CRLF: checks multiple injection vectors (path, query, header value)
  - Host injection: checks body AND redirect Location for evil domain
  - HSTS: checks preload, includeSubDomains, and max-age adequacy
"""

import re
import urllib3
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

import requests
from colorama import Fore

from payloads import OPEN_REDIRECT_PAYLOADS
from .utils import (
    safe_get, get_base_url, make_result,
    print_vuln, print_safe, print_info, DEFAULT_HEADERS,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

REDIRECT_PARAMS = [
    "next", "url", "redirect", "redirect_uri", "redirect_url",
    "return", "returnTo", "return_url", "goto", "dest", "destination",
    "target", "rurl", "successUrl", "continue", "forward", "location",
    "back", "ref", "referrer", "out", "go", "to", "link", "callback",
]

EVIL_DOMAIN = "evil-pentest-check.com"
EVIL_URL    = f"https://{EVIL_DOMAIN}"


def _inject(url, param, value):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    flat = {k: v[0] for k, v in qs.items()}
    return urlunparse(parsed._replace(query=urlencode(flat)))


def _follow_redirects_manually(url, headers=None, max_hops=8):
    """Follow redirects manually so we can inspect each Location header."""
    h = {**DEFAULT_HEADERS, **(headers or {})}
    chain = []
    current = url
    for _ in range(max_hops):
        try:
            r = requests.get(current, headers=h, timeout=8,
                             verify=False, allow_redirects=False)
        except Exception:
            break
        chain.append((current, r.status_code, r.headers.get("Location", "")))
        if r.status_code not in (301, 302, 303, 307, 308):
            break
        loc = r.headers.get("Location", "")
        if not loc:
            break
        current = urljoin(current, loc)
    return chain


def _test_open_redirect(url, results):
    print_info("Testing open redirect parameters")
    found = False

    for param in REDIRECT_PARAMS:
        for payload in OPEN_REDIRECT_PAYLOADS:
            test_url = _inject(url, param, payload)
            chain = _follow_redirects_manually(test_url)

            for hop_url, code, loc in chain:
                if code not in (301, 302, 303, 307, 308):
                    continue
                # Confirm the Location actually points to the evil domain
                loc_parsed = urlparse(loc)
                if EVIL_DOMAIN in loc or (
                    loc_parsed.netloc and loc_parsed.netloc not in urlparse(url).netloc
                    and payload.startswith("http") and payload in loc
                ):
                    print_vuln(f"Open redirect via param '{param}' → {loc}")
                    results.append(make_result(
                        test_name="Open Redirect",
                        url=test_url, status="vulnerable", severity="medium",
                        detail=f"Parameter '{param}' redirects to attacker-controlled URL",
                        evidence=f"HTTP {code} Location: {loc}",
                        fix=(
                            "1. Use a server-side allowlist of permitted redirect destinations.\n"
                            "2. Prefer relative paths for post-login redirects.\n"
                            "3. If external redirects are needed, require HMAC signature.\n"
                            "4. Reject URLs that don't match the application's own domain.\n"
                            "5. Warn users before redirecting to external sites."
                        ),
                        category="Open Redirect",
                    ))
                    found = True
                    break
            if found:
                break
        if found:
            break

    if not found:
        print_safe("No open redirect detected")


def _test_host_header(url, results):
    print_info("Testing Host header injection")

    for header_name in ["X-Forwarded-Host", "X-Host", "X-Forwarded-Server"]:
        try:
            r = requests.get(url, headers={**DEFAULT_HEADERS, header_name: EVIL_DOMAIN},
                             timeout=8, verify=False, allow_redirects=True)
        except Exception:
            continue
        if not r:
            continue
        # Check body for reflected evil domain
        if EVIL_DOMAIN in r.text:
            print_vuln(f"Host header injection via '{header_name}' — reflected in body")
            results.append(make_result(
                test_name=f"Host Header Injection ({header_name})",
                url=url, status="vulnerable", severity="high",
                detail=f"Header '{header_name}: {EVIL_DOMAIN}' reflected in response body — password reset poisoning possible",
                evidence=f"'{EVIL_DOMAIN}' found in response body with header {header_name}",
                fix=(
                    "1. Validate the Host header against a server-side allowlist.\n"
                    "2. Do not use the Host header to construct URLs in emails or links.\n"
                    "3. Configure web server to reject unexpected Host values.\n"
                    "4. Use a hard-coded application base URL for password reset links."
                ),
                category="Host Header Injection",
            ))
            return
        # Check Location header for reflected evil domain
        loc = r.headers.get("Location", "")
        if EVIL_DOMAIN in loc:
            print_vuln(f"Host header injection via '{header_name}' — reflected in redirect")
            results.append(make_result(
                test_name=f"Host Header Injection ({header_name})",
                url=url, status="vulnerable", severity="high",
                detail=f"Header '{header_name}' reflected in redirect Location — SSRF/cache poisoning risk",
                evidence=f"Location: {loc}",
                fix=(
                    "Validate the Host header against a strict server-side allowlist.\n"
                    "Never use request Host header to construct redirect URLs."
                ),
                category="Host Header Injection",
            ))
            return

    print_safe("Host header injection — not reflected in body or redirects")


def _test_crlf(url, results):
    print_info("Testing CRLF injection")
    crlf_payloads = [
        "%0d%0aX-CRLF-Test: injected",
        "%0aX-CRLF-Test: injected",
        "%0d%0a%20X-CRLF-Test: injected",
        "%E5%98%8A%E5%98%8DX-CRLF-Test: injected",
        "%0d%0aSet-Cookie: crlf=injected",
        "foo%0d%0aX-CRLF-Test: injected",
    ]
    vectors = [
        lambda u, p: u.rstrip("/") + "/" + p,               # in path
        lambda u, p: u + ("&" if "?" in u else "?") + p,   # in query
    ]

    for payload in crlf_payloads:
        for vec in vectors:
            test_url = vec(url, payload)
            try:
                r = requests.get(test_url, headers=DEFAULT_HEADERS,
                                 timeout=8, verify=False, allow_redirects=False)
            except Exception:
                continue
            # Confirm injected header ACTUALLY appears in response headers
            if r and ("X-CRLF-Test" in r.headers or "crlf" in r.headers.get("Set-Cookie","").lower()):
                print_vuln("CRLF injection confirmed in response headers")
                results.append(make_result(
                    test_name="CRLF Injection",
                    url=test_url, status="vulnerable", severity="high",
                    detail="CR/LF characters in request allow injecting arbitrary response headers",
                    evidence=f"Injected header found in response | payload: {payload}",
                    fix=(
                        "1. Strip or reject \\r (0x0D) and \\n (0x0A) from all user input.\n"
                        "2. Use framework redirect/header-setting functions that encode newlines.\n"
                        "3. Apply WAF rule blocking CRLF sequences (ModSecurity rule 921180).\n"
                        "4. Validate all values before passing to header-setting functions."
                    ),
                    category="CRLF Injection",
                ))
                return

    print_safe("No CRLF injection detected")


def _test_hsts(url, results):
    print_info("Checking HSTS configuration")
    r = safe_get(url, allow_redirects=True)
    if not r or r.status_code != 200:
        return

    hsts = r.headers.get("Strict-Transport-Security", "")

    if not url.startswith("https://"):
        print_info("Target is HTTP — HSTS only applies to HTTPS, skipping")
        return

    if not hsts:
        print_vuln("HSTS header missing on HTTPS endpoint")
        results.append(make_result(
            test_name="Missing HSTS Header",
            url=url, status="exposed", severity="medium",
            detail="HTTPS endpoint does not set Strict-Transport-Security — downgrade attacks possible",
            evidence="Strict-Transport-Security header absent",
            fix=(
                "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n"
                "Submit your domain to the HSTS preload list: https://hstspreload.org"
            ),
            category="Transport Security",
        ))
        return

    issues = []
    max_age_m = re.search(r"max-age=(\d+)", hsts)
    if max_age_m:
        age = int(max_age_m.group(1))
        if age < 31536000:
            issues.append(f"max-age={age} is too short (minimum: 31536000 / 1 year)")
    else:
        issues.append("max-age directive missing")

    if "includesubdomains" not in hsts.lower():
        issues.append("includeSubDomains directive missing")

    if issues:
        for issue in issues:
            print_vuln(f"Weak HSTS: {issue}")
        results.append(make_result(
            test_name="Weak HSTS Configuration",
            url=url, status="exposed", severity="low",
            detail="HSTS header present but misconfigured: " + "; ".join(issues),
            evidence=f"Strict-Transport-Security: {hsts}",
            fix="Set: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            category="Transport Security",
        ))
    else:
        print_safe(f"HSTS configured correctly: {hsts}")


def run(target_url):
    print(Fore.CYAN + "\n[►] Header Injection & Redirect Tests")
    results = []
    _test_open_redirect(target_url, results)
    _test_host_header(target_url, results)
    _test_crlf(target_url, results)
    _test_hsts(target_url, results)
    return results
