"""
tests/utils.py -- Shared helpers for all test modules.
"""

import re
import time
import requests
import urllib3
from urllib.parse import urlparse, urljoin, urlencode, parse_qs, urlunparse
from colorama import Fore, Style
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_TIMEOUT = 14
DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "gzip, deflate",
    "Connection":      "close",
}


def make_result(test_name, url, status, detail,
                severity="info", evidence="", fix="", category=""):
    return {
        "test_name": test_name,
        "url":       url,
        "status":    status,
        "severity":  severity,
        "detail":    detail,
        "evidence":  evidence,
        "fix":       fix,
        "category":  category,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


# ── HTTP helpers ──────────────────────────────────────────────────────────────

def safe_get(url, headers=None, params=None, timeout=DEFAULT_TIMEOUT,
             allow_redirects=False):
    h = {**DEFAULT_HEADERS, **(headers or {})}
    try:
        return requests.get(url, headers=h, params=params, timeout=timeout,
                            allow_redirects=allow_redirects, verify=False)
    except Exception:
        return None


def safe_post(url, data=None, json=None, headers=None, timeout=DEFAULT_TIMEOUT):
    h = {**DEFAULT_HEADERS, **(headers or {})}
    try:
        return requests.post(url, data=data, json=json, headers=h,
                             timeout=timeout, allow_redirects=False, verify=False)
    except Exception:
        return None


def safe_request(method, url, headers=None, data=None, timeout=DEFAULT_TIMEOUT):
    h = {**DEFAULT_HEADERS, **(headers or {})}
    try:
        return requests.request(method, url, headers=h, data=data,
                                timeout=timeout, allow_redirects=False, verify=False)
    except Exception:
        return None


def get_base_url(url):
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def inject_param(url, param, payload):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    flat = {k: v[0] for k, v in qs.items()}
    return urlunparse(parsed._replace(query=urlencode(flat)))


def build_url(base, path):
    return urljoin(base.rstrip("/") + "/", path.lstrip("/"))


# ── Output helpers ─────────────────────────────────────────────────────────────

def print_vuln(msg): print(f"{Fore.RED}  [VULN]{Style.RESET_ALL} {msg}")
def print_safe(msg): print(f"{Fore.GREEN}  [SAFE]{Style.RESET_ALL} {msg}")
def print_info(msg): print(f"{Fore.CYAN}  [INFO]{Style.RESET_ALL} {msg}")


# ── DB error patterns ─────────────────────────────────────────────────────────

_DB_PATTERNS = [
    # MySQL
    r"you have an error in your sql syntax",
    r"warning: mysql_",
    r"mysql_fetch_array\(\)",
    r"mysql_num_rows\(\)",
    r"supplied argument is not a valid mysql",
    r"column count doesn't match value count",
    r"unknown column '[^']+' in 'field list'",
    # MSSQL
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"microsoft ole db provider for sql server",
    r"odbc sql server driver",
    r"syntax error converting the varchar",
    r"\[microsoft\]\[odbc sql server driver\]",
    # PostgreSQL
    r"pg_query\(\) expects",
    r"pg::syntaxerror",
    r"syntax error at or near",
    r"unterminated quoted string at or near",
    r"invalid input syntax for type",
    # Oracle
    r"ora-\d{5}",
    r"oracle.*driver",
    # SQLite
    r"sqliteexception",
    r"sqlite_error",
    r"sqlite3\.operationalerror",
    r"near \"[^\"]+\": syntax error",
    # Generic
    r"syntax error or access violation",
    r"database query failed",
    r"sql syntax.*error",
    r"jdbc\.sqlexception",
    r"com\.mysql\.jdbc",
    r"org\.postgresql\.util",
]
_DB_RE = re.compile("|".join(_DB_PATTERNS), re.IGNORECASE)


def contains_db_error(text):
    m = _DB_RE.search(text)
    return m.group(0)[:80] if m else None


# ── Page crawling ──────────────────────────────────────────────────────────────

def crawl_params(base_url, max_links=50):
    """
    Fetch base_url and extract all same-host URLs with query parameters.
    Also extracts URLs from JS src attributes and common form actions.
    """
    urls = set()
    r = safe_get(base_url, allow_redirects=True)
    if not r or r.status_code != 200:
        return []
    base_host = urlparse(base_url).netloc
    soup = BeautifulSoup(r.text, "html.parser")

    # href links
    for tag in soup.find_all("a", href=True):
        href = tag["href"].strip()
        abs_url = urljoin(base_url, href)
        p = urlparse(abs_url)
        if p.netloc == base_host and p.query:
            urls.add(abs_url)

    # form actions
    for form in soup.find_all("form", action=True):
        action = urljoin(base_url, form["action"])
        p = urlparse(action)
        if p.netloc == base_host and p.query:
            urls.add(action)

    # JS-embedded paths
    js_texts = []
    for tag in soup.find_all("script"):
        if not tag.get("src") and tag.string:
            js_texts.append(tag.string)
    for m in re.finditer(r'["\']([^"\']*\?[^"\']{3,80})["\']', " ".join(js_texts)):
        candidate = m.group(1)
        abs_url = urljoin(base_url, candidate)
        p = urlparse(abs_url)
        if p.netloc == base_host and p.query:
            urls.add(abs_url)

    return list(urls)[:max_links]


def collect_forms(url):
    """Collect all HTML forms from a page with their fields."""
    r = safe_get(url, allow_redirects=True)
    if not r or r.status_code != 200:
        return []
    soup = BeautifulSoup(r.text, "html.parser")
    forms = []
    for form in soup.find_all("form"):
        action = urljoin(url, form.get("action") or url)
        method = (form.get("method") or "get").lower()
        fields = {}
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            ftype = inp.get("type", "text").lower()
            if ftype in ("submit", "button", "image", "reset"):
                continue
            val = inp.get("value") or (
                "test@pentest.com" if ftype == "email" else
                "testvalue123"
            )
            fields[name] = val
        if fields:
            forms.append({
                "action": action,
                "method": method,
                "fields": fields,
                "source": url,
            })
    return forms


# ── Security headers ───────────────────────────────────────────────────────────

SECURITY_HEADERS = [
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy",
]


def check_security_headers(response):
    return [h for h in SECURITY_HEADERS if h not in response.headers]


# ── Soft-404 detection ────────────────────────────────────────────────────────

def get_baseline_404_len(base_url):
    """
    Fetch two different random nonexistent paths and average their response lengths.
    More reliable than a single request.
    """
    import uuid
    lengths = []
    for _ in range(2):
        path = f"/this-path-does-not-exist-{uuid.uuid4().hex[:8]}"
        r = safe_get(f"{base_url}{path}", allow_redirects=True)
        if r:
            lengths.append(len(r.text))
    return int(sum(lengths) / len(lengths)) if lengths else 0


def is_soft_404(response, baseline_len, tolerance=80):
    """
    Return True if the response looks like a soft 404 disguised as 200.
    Uses both length comparison and content heuristics.
    """
    if response is None or response.status_code != 200:
        return True
    body = response.text
    # Too short to be real content
    if len(body) < 100:
        return True
    # Within tolerance of the 404 baseline
    if baseline_len and abs(len(body) - baseline_len) < tolerance:
        return True
    # Contains 404/not-found keywords and no real content markers
    lower = body.lower()
    not_found_signals = ("404", "not found", "page not found",
                         "does not exist", "no such page")
    if sum(s in lower for s in not_found_signals) >= 2 and len(body) < 3000:
        return True
    return False


def is_html(response):
    ct = response.headers.get("Content-Type", "")
    return "html" in ct.lower()
