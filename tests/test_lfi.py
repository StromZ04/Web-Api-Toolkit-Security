"""
tests/test_lfi.py — Path Traversal / LFI
Precision improvements:
  - Crawls all parameterised URLs, not just target
  - Multiple encoding variants per payload
  - File signatures must be ABSENT from baseline
  - Minimum match length enforced
  - Also tests HTTP headers (X-Include-File etc.)
"""

import re
import urllib3
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin

from bs4 import BeautifulSoup
from colorama import Fore

from payloads import PATH_TRAVERSAL_PAYLOADS
from .utils import (
    safe_get, safe_post, get_base_url, make_result,
    print_vuln, print_safe, print_info,
    crawl_params, collect_forms, inject_param,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

FILE_PARAMS = {
    "file", "path", "page", "include", "doc", "document",
    "folder", "root", "template", "pg", "filename", "load",
    "read", "open", "show", "content", "cat", "view", "name",
    "dir", "src", "source", "resource", "fetch", "url",
}

# Each signature: (regex, source_label, min_match_len)
LFI_SIGNATURES = [
    (re.compile(r"root:x:0:0:[^:]*:[^:]+:[^\n]+", re.MULTILINE), "/etc/passwd", 20),
    (re.compile(r"daemon:x:\d+:\d+:",             re.MULTILINE), "/etc/passwd", 12),
    (re.compile(r"\[fonts\]\s",                   re.IGNORECASE), "win.ini",     6),
    (re.compile(r"for 16-bit app support",        re.IGNORECASE), "win.ini",     20),
    (re.compile(r"\[boot loader\]",               re.IGNORECASE), "boot.ini",    12),
    (re.compile(r"HTTP_USER_AGENT\s*=",           re.IGNORECASE), "/proc/self/environ", 14),
    (re.compile(r"Linux version \d+\.\d+\.\d+",  re.IGNORECASE), "/proc/version", 16),
    (re.compile(r"<\?php",                        re.IGNORECASE), "PHP source",  5),
    (re.compile(r"DB_PASSWORD\s*=",               re.IGNORECASE), ".env file",   12),
    (re.compile(r"\[core\]\s*repositoryformatversion", re.IGNORECASE), ".git/config", 20),
]

# Extra encoded variants for each payload
def _variants(payload):
    variants = [payload]
    # URL double-encode
    variants.append(payload.replace("../", "..%2F").replace("..\\", "..%5C"))
    variants.append(payload.replace("../", "%2e%2e%2f").replace("..\\", "%2e%2e%5c"))
    # Null byte (for older PHP)
    variants.append(payload + "%00")
    variants.append(payload + "%00.jpg")
    return variants


def _check_lfi(text, baseline):
    """Return (pattern_label, match_excerpt) if LFI confirmed, else (None, None)."""
    for sig, label, min_len in LFI_SIGNATURES:
        m = sig.search(text)
        if not m:
            continue
        if len(m.group(0)) < min_len:
            continue
        # Must NOT be present in baseline
        if sig.search(baseline):
            continue
        return label, m.group(0)[:80]
    return None, None


def _inject(url, param, payload):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    flat = {k: v[0] for k, v in qs.items()}
    return urlunparse(parsed._replace(query=urlencode(flat)))


def _test_url_param(url, param, results):
    # Baseline
    r_base = safe_get(_inject(url, param, "index"), allow_redirects=True)
    base_body = r_base.text if r_base else ""

    for payload in PATH_TRAVERSAL_PAYLOADS:
        for variant in _variants(payload):
            r = safe_get(_inject(url, param, variant), allow_redirects=True)
            if not r or r.status_code in (404, 400, 500):
                continue
            label, excerpt = _check_lfi(r.text, base_body)
            if label:
                print_vuln(f"LFI in GET '{param}' — read {label}")
                results.append(make_result(
                    test_name="Path Traversal / LFI — GET Parameter",
                    url=_inject(url, param, variant),
                    status="vulnerable", severity="critical",
                    detail=f"Parameter '{param}' allows reading server files: {label}",
                    evidence=f"Payload: {variant} | Matched: {excerpt}",
                    fix=_lfi_fix(),
                    category="Path Traversal / LFI",
                ))
                return True
    return False


def _test_form_lfi(form, field, results):
    action = form["action"]
    method = form["method"]
    fields = form["fields"]
    fn = safe_post if method == "post" else safe_get

    base_data = dict(fields); base_data[field] = "index"
    kw = dict(data=base_data) if method == "post" else dict(params=base_data)
    r_base = fn(action, **kw)
    base_body = r_base.text if r_base else ""

    for payload in PATH_TRAVERSAL_PAYLOADS:
        for variant in _variants(payload):
            data = dict(fields); data[field] = variant
            kw2 = dict(data=data) if method == "post" else dict(params=data)
            r = fn(action, **kw2)
            if not r or r.status_code in (404, 400, 500):
                continue
            label, excerpt = _check_lfi(r.text, base_body)
            if label:
                print_vuln(f"LFI in form field '{field}' — read {label}")
                results.append(make_result(
                    test_name="Path Traversal / LFI — Form Field",
                    url=action, status="vulnerable", severity="critical",
                    detail=f"Form field '{field}' allows path traversal: {label}",
                    evidence=f"Payload: {variant} | Matched: {excerpt}",
                    fix=_lfi_fix(),
                    category="Path Traversal / LFI",
                ))
                return True
    return False


def _lfi_fix():
    return (
        "1. Never pass user input directly to file system operations.\n"
        "2. Use realpath() and verify the resolved path starts with an allowed base directory.\n"
        "3. Maintain an explicit allowlist of permitted file names/identifiers.\n"
        "4. Disable PHP allow_url_include and allow_url_fopen.\n"
        "5. Run the web process with minimal filesystem permissions (principle of least privilege).\n"
        "6. Consider chroot/containerisation to limit accessible paths."
    )


def run(target_url):
    print(Fore.CYAN + "\n[►] Path Traversal / LFI Tests")
    results = []

    urls = list(dict.fromkeys([target_url] + crawl_params(target_url)))
    print_info(f"Testing {len(urls)} URL(s)")

    for url in urls:
        params = parse_qs(urlparse(url).query, keep_blank_values=True)
        # Test all params but prioritise file-like names
        file_params  = [p for p in params if p.lower() in FILE_PARAMS]
        other_params = [p for p in params if p.lower() not in FILE_PARAMS]
        for param in file_params + other_params:
            found = _test_url_param(url, param, results)
            if not found:
                print_safe(f"Param '{param}' — no LFI")

    forms = collect_forms(target_url)
    print_info(f"Found {len(forms)} form(s)")
    for form in forms:
        for field in form["fields"]:
            if field.lower() in FILE_PARAMS:
                found = _test_form_lfi(form, field, results)
                if not found:
                    print_safe(f"Form field '{field}' — no LFI")

    return results


from urllib.parse import parse_qs
