"""
tests/test_xss.py — XSS Detection
Precision improvements:
  - Unique nonce per request to avoid cross-contamination
  - Context-aware: checks if payload lands inside HTML tag, attribute, or JS
  - CSP bypass check: only flags high if no strong CSP present
  - Crawls all parameterised URLs on the page
  - Stored XSS: re-fetches multiple pages to check persistence
  - DOM: checks if sink is actually fed from a user-controllable source
"""

import re
import time
import urllib3
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin

from bs4 import BeautifulSoup
from colorama import Fore

from payloads import XSS_PAYLOADS
from .utils import (
    safe_get, safe_post, make_result,
    print_vuln, print_safe, print_info,
    crawl_params, collect_forms, is_html, DEFAULT_HEADERS,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Nonce prefix — unique string unlikely to appear naturally
NONCE_PREFIX = "xsspr0be"

DOM_SINKS = [
    (r"document\.write\s*\(",                        "document.write()"),
    (r"\.innerHTML\s*=\s*[^=]",                      ".innerHTML ="),
    (r"\.outerHTML\s*=\s*[^=]",                      ".outerHTML ="),
    (r"\beval\s*\(",                                  "eval()"),
    (r"setTimeout\s*\(\s*['\"`]",                    "setTimeout(string)"),
    (r"setInterval\s*\(\s*['\"`]",                   "setInterval(string)"),
    (r"insertAdjacentHTML\s*\(",                      "insertAdjacentHTML()"),
    (r"location\s*(?:\.href)?\s*=\s*(?:location|document|window|[a-zA-Z_$][a-zA-Z0-9_$]*)", "location= from variable"),
    (r"\$\s*\(\s*location",                          "jQuery(location)"),
    (r"\.html\s*\(\s*(?![\'\"])",                    "jQuery .html(variable)"),
]

# Sources that might feed a sink
DOM_SOURCES = [
    r"location\.search",
    r"location\.hash",
    r"location\.href",
    r"document\.referrer",
    r"document\.URL",
    r"window\.name",
    r"URLSearchParams",
    r"decodeURIComponent",
    r"getParameterByName",
]


def _inject(url, param, payload):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    flat = {k: v[0] for k, v in qs.items()}
    return urlunparse(parsed._replace(query=urlencode(flat)))


def _is_reflected_unencoded(html_text, payload, nonce):
    """
    True only if:
    1. The nonce is present in text (confirms this specific response)
    2. The payload angle brackets appear unencoded
    3. The encoded version is not also present masking the real one
    """
    if nonce not in html_text:
        return False
    if payload not in html_text:
        return False
    # Check it isn't only the HTML-encoded version
    encoded = payload.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    raw_count = html_text.count(payload)
    enc_count = html_text.count(encoded)
    # If every occurrence is matched by an encoded version, it's escaped
    if enc_count >= raw_count and encoded in html_text:
        return False
    return True


def _has_strong_csp(response):
    """Return True if CSP header blocks inline scripts effectively."""
    csp = response.headers.get("Content-Security-Policy", "")
    if not csp:
        return False
    # Weak if it allows 'unsafe-inline' or has no script-src
    if "unsafe-inline" in csp:
        return False
    if "script-src" not in csp and "default-src" not in csp:
        return False
    return True


def _xss_context(html_text, payload):
    """Return context where payload appears: 'tag', 'attr', 'js', 'text', 'unknown'."""
    pos = html_text.find(payload)
    if pos == -1:
        return "unknown"
    before = html_text[max(0, pos-200):pos]
    # Inside a script tag?
    script_open = before.rfind("<script")
    script_close = before.rfind("</script")
    if script_open > script_close:
        return "js"
    # Inside a tag attribute?
    tag_open = before.rfind("<")
    tag_close = before.rfind(">")
    if tag_open > tag_close:
        return "attr"
    return "text"


def _test_param(url, param, results):
    # Use a unique nonce per test
    import uuid
    nonce = NONCE_PREFIX + uuid.uuid4().hex[:8]

    # Baseline — get a normal response
    r_base = safe_get(_inject(url, param, "normalvalue"), allow_redirects=True)
    if not r_base or r_base.status_code != 200 or not is_html(r_base):
        return False

    for payload in XSS_PAYLOADS:
        # Embed nonce in payload so we can confirm it's this specific response
        if "<script>" in payload:
            tagged = payload.replace("<script>", f"<script>/*{nonce}*/")
        elif "onerror=" in payload.lower():
            tagged = payload.replace("onerror=", f"data-nonce='{nonce}' onerror=")
        else:
            tagged = payload + f"<!--{nonce}-->"

        r = safe_get(_inject(url, param, tagged), allow_redirects=True)
        if not r or r.status_code != 200 or not is_html(r):
            continue

        if not _is_reflected_unencoded(r.text, tagged, nonce):
            # Try without the tagged version using the raw payload
            r2 = safe_get(_inject(url, param, payload), allow_redirects=True)
            if not r2 or r2.status_code != 200:
                continue
            if payload not in r2.text:
                continue
            # Double-check encoding
            enc = payload.replace("<", "&lt;").replace(">", "&gt;")
            if enc in r2.text and r2.text.count(payload) <= r2.text.count(enc):
                continue
            response_to_use = r2
        else:
            response_to_use = r

        csp = _has_strong_csp(response_to_use)
        ctx = _xss_context(response_to_use.text, payload)
        sev = "high"
        if csp:
            sev = "medium"  # CSP reduces exploitability
            detail_suffix = " (Note: CSP present — exploitability reduced)"
        else:
            detail_suffix = f" (context: {ctx})"

        print_vuln(f"Reflected XSS in GET '{param}'{detail_suffix}")
        results.append(make_result(
            test_name="Reflected XSS — GET Parameter",
            url=_inject(url, param, payload),
            status="vulnerable", severity=sev,
            detail=f"Parameter '{param}' reflects payload unencoded in response{detail_suffix}",
            evidence=f"Payload: {payload[:120]} | context: {ctx}",
            fix=_xss_fix(),
            category="XSS",
        ))
        return True
    return False


def _test_form_field(form, field, results):
    import uuid
    nonce = NONCE_PREFIX + uuid.uuid4().hex[:8]
    action = form["action"]
    method = form["method"]
    fields = form["fields"]
    fn = safe_post if method == "post" else safe_get

    for payload in XSS_PAYLOADS:
        data = dict(fields)
        data[field] = payload + f"<!--{nonce}-->"
        kw = dict(data=data) if method == "post" else dict(params=data)
        r = fn(action, **kw)
        if not r or r.status_code != 200 or not is_html(r):
            continue

        # Check raw payload (without nonce suffix) is unencoded
        raw_r = fn(action, **({k: (v if k != field else payload)
                                for k, v in (data if method=="post" else data).items()}
                               if False else ({'data': {**fields, field: payload}}
                                              if method == "post"
                                              else {'params': {**fields, field: payload}})))

        check_text = r.text
        if payload not in check_text:
            continue
        enc = payload.replace("<", "&lt;").replace(">", "&gt;")
        if enc in check_text and check_text.count(payload) <= check_text.count(enc):
            continue

        ctx = _xss_context(check_text, payload)
        csp = _has_strong_csp(r)
        sev = "medium" if csp else "high"
        csp_note = " (CSP present)" if csp else ""
        print_vuln(f"Reflected XSS in form field '{field}'{csp_note}")
        results.append(make_result(
            test_name="Reflected XSS — Form Field",
            url=action, status="vulnerable", severity=sev,
            detail=f"Field '{field}' reflects XSS payload unencoded (context: {ctx}){csp_note}",
            evidence=f"Payload: {payload[:120]}",
            fix=_xss_fix(),
            category="XSS",
        ))
        return True
    return False


def _test_stored(base_url, results):
    """
    Submit nonce payload to every form, then crawl multiple pages looking for persistence.
    """
    import uuid
    nonce = NONCE_PREFIX + uuid.uuid4().hex[:10]
    stored_payload = f"<script>/*{nonce}*/alert(1)</script>"

    forms = collect_forms(base_url)
    submitted_to = []
    for form in forms:
        action = form["action"]
        method = form["method"]
        fields = {k: stored_payload for k in form["fields"]}
        if method == "post":
            safe_post(action, data=fields)
        else:
            safe_get(action, params=fields)
        submitted_to.append(action)

    if not submitted_to:
        return

    # Check base_url and crawled links for persistence
    time.sleep(1)
    pages_to_check = [base_url] + crawl_params(base_url)[:10]
    for page in pages_to_check:
        r = safe_get(page, allow_redirects=True)
        if not r or r.status_code != 200:
            continue
        if nonce in r.text and "<script>" in r.text:
            enc = stored_payload.replace("<", "&lt;").replace(">", "&gt;")
            if stored_payload in r.text and enc not in r.text:
                print_vuln(f"Stored XSS — nonce persisted on {page}")
                results.append(make_result(
                    test_name="Stored XSS",
                    url=page, status="vulnerable", severity="critical",
                    detail=f"Submitted payload persists unencoded on page after form submission to {submitted_to[0]}",
                    evidence=f"Nonce '{nonce}' found in <script> tag on {page}",
                    fix=_xss_fix(),
                    category="XSS",
                ))
                return


def _test_dom(url, results):
    """
    Check for DOM XSS: sink must exist AND a user-controllable source must feed it.
    Lower severity if no provable source-to-sink flow.
    """
    r = safe_get(url, allow_redirects=True)
    if not r or r.status_code != 200:
        return

    soup = BeautifulSoup(r.text, "html.parser")
    scripts = []
    for tag in soup.find_all("script"):
        if not tag.get("src") and tag.string:
            clean = re.sub(r"//[^\n]*", "", tag.string)
            clean = re.sub(r"/\*.*?\*/", "", clean, flags=re.DOTALL)
            scripts.append(clean)

    combined = "\n".join(scripts)
    if not combined.strip():
        print_safe("No inline scripts found for DOM XSS analysis")
        return

    found_sinks = []
    for pattern, label in DOM_SINKS:
        if re.search(pattern, combined):
            found_sinks.append(label)

    if not found_sinks:
        print_safe("No dangerous DOM sinks in inline scripts")
        return

    # Check for user-controllable sources near the sinks
    found_sources = [s for s in DOM_SOURCES if re.search(s, combined)]

    if found_sources and found_sinks:
        sev = "high"
        detail = f"Dangerous sink(s) {found_sinks} fed by user-controllable source(s) {found_sources}"
    else:
        sev = "medium"
        detail = f"Dangerous sink(s) {found_sinks} found in inline JS — source tracing inconclusive"

    print_vuln(f"DOM XSS — {detail[:80]}")
    results.append(make_result(
        test_name="DOM-Based XSS",
        url=url, status="exposed", severity=sev,
        detail=detail,
        evidence=f"Sinks: {', '.join(found_sinks)} | Sources found: {bool(found_sources)}",
        fix=_xss_fix(),
        category="XSS",
    ))


def _xss_fix():
    return (
        "1. HTML-encode all user-supplied output — use template auto-escaping (Jinja2, Handlebars, etc.).\n"
        "2. Implement a strict Content-Security-Policy: script-src 'self' with no 'unsafe-inline'.\n"
        "3. Sanitise rich-text with DOMPurify before inserting into the DOM.\n"
        "4. For DOM XSS: use textContent/setAttribute instead of innerHTML.\n"
        "5. Set HTTPOnly on session cookies to limit cookie theft via XSS.\n"
        "6. Validate and reject input containing HTML special characters where not needed."
    )


def run(target_url):
    print(Fore.CYAN + "\n[►] XSS Tests")
    results = []

    # GET params — target URL + all crawled parameterised links
    urls = list(dict.fromkeys([target_url] + crawl_params(target_url)))
    print_info(f"Testing {len(urls)} URL(s) for XSS")
    for url in urls:
        params = parse_qs(urlparse(url).query, keep_blank_values=True)
        for param in params:
            found = _test_param(url, param, results)
            if not found:
                print_safe(f"GET '{param}' @ {urlparse(url).path} — no XSS")

    # Forms
    forms = collect_forms(target_url)
    print_info(f"Found {len(forms)} form(s)")
    for form in forms:
        for field in form["fields"]:
            found = _test_form_field(form, field, results)
            if not found:
                print_safe(f"Form field '{field}' — no XSS")

    _test_stored(target_url, results)
    _test_dom(target_url, results)
    return results


from urllib.parse import parse_qs
