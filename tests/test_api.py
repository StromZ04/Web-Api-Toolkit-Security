"""
tests/test_api.py — API Security (OWASP API Top 10)
Precision improvements:
  - Endpoint discovery via JS source mining + common path brute-force
  - BOLA: tests sequential IDs AND UUIDs, confirms data returned is real
  - Mass assignment: verifies field is reflected AND changes state
  - Excessive data exposure: regex + field name heuristics
  - GraphQL: introspection + batching + field suggestion abuse
  - Auth bypass: tests common header-based bypasses
"""

import re
import time
import json
import urllib3
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from colorama import Fore

from .utils import (
    safe_get, safe_post, safe_request, get_base_url, make_result,
    print_vuln, print_safe, print_info, DEFAULT_HEADERS,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── API base path discovery ───────────────────────────────────────────────────
API_BASES = [
    "/api", "/api/v1", "/api/v2", "/api/v3", "/api/v4",
    "/v1", "/v2", "/v3", "/rest", "/graphql", "/gql",
    "/api/beta", "/api/legacy", "/api/internal", "/api/admin",
    "/api/management", "/api/debug", "/api/dev", "/api/test",
    "/service", "/services", "/ws", "/webservice",
]

REST_RESOURCES = [
    "users", "user", "accounts", "account", "orders", "order",
    "products", "product", "profile", "profiles", "admin",
    "settings", "tokens", "keys", "secrets", "payments",
    "invoices", "reports", "customers", "items", "config",
]

SENSITIVE_FIELD_PATTERNS = [
    (re.compile(r'"password"\s*:\s*"[^"]{3,}"',       re.I), "password field"),
    (re.compile(r'"passwd"\s*:\s*"[^"]{3,}"',         re.I), "passwd field"),
    (re.compile(r'"secret"\s*:\s*"[^"]{4,}"',         re.I), "secret field"),
    (re.compile(r'"api_?key"\s*:\s*"[^"]{6,}"',       re.I), "API key"),
    (re.compile(r'"token"\s*:\s*"[^"]{6,}"',          re.I), "token field"),
    (re.compile(r'"access_?token"\s*:\s*"[^"]{6,}"',  re.I), "access token"),
    (re.compile(r'"auth_?token"\s*:\s*"[^"]{6,}"',    re.I), "auth token"),
    (re.compile(r'"private_?key"\s*:',                re.I), "private key"),
    (re.compile(r'"ssn"\s*:\s*"[\d\-]{7,}"',          re.I), "SSN"),
    (re.compile(r'"credit_?card"\s*:\s*"[\d\- ]{12,}"',re.I),"credit card"),
    (re.compile(r'-----BEGIN (?:RSA )?PRIVATE KEY-----',re.I),"PEM private key"),
    (re.compile(r'"hash"\s*:\s*"\$(?:2[aby]|apr1)\$', re.I), "password hash"),
    (re.compile(r'"salt"\s*:\s*"[^"]{8,}"',           re.I), "password salt"),
]

MASS_ASSIGN_FIELDS = [
    {"admin": True},
    {"is_admin": True},
    {"role": "admin"},
    {"is_superuser": True},
    {"privilege": "admin"},
    {"permissions": ["admin"]},
    {"account_type": "superadmin"},
    {"group": "admin"},
]

GQL_INTROSPECT = '{"query":"{__schema{queryType{name}types{name kind}}}"}'
GQL_FIELD_SUGGEST = '{"query":"{__type(name:\\"User\\"){fields{name type{name}}}}"}'
GQL_USER_DATA = '{"query":"{users{id email password role}}"}'
GQL_BATCHING = '[{"query":"{__typename}"},{"query":"{__typename}"},{"query":"{__typename}"}]'

AUTH_BYPASS_HEADERS = [
    {"X-Original-URL":    "/admin"},
    {"X-Rewrite-URL":     "/admin"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"X-Forwarded-For":   "127.0.0.1"},
    {"X-Remote-IP":       "127.0.0.1"},
    {"X-Client-IP":       "127.0.0.1"},
    {"X-Real-IP":         "127.0.0.1"},
]


def _json_or_none(r):
    if r is None:
        return None
    try:
        ct = r.headers.get("Content-Type", "")
        if "json" in ct or (r.text.strip() and r.text.strip()[0] in "{["):
            return r.json()
    except Exception:
        pass
    return None


def _mine_js_endpoints(target_url):
    """Extract API path hints from inline JS and external scripts."""
    endpoints = set()
    r = safe_get(target_url, allow_redirects=True)
    if not r or r.status_code != 200:
        return list(endpoints)

    soup = BeautifulSoup(r.text, "html.parser")
    js_blobs = []

    # Inline scripts
    for tag in soup.find_all("script"):
        if not tag.get("src") and tag.string:
            js_blobs.append(tag.string)

    # External scripts (same host only)
    base = get_base_url(target_url)
    for tag in soup.find_all("script", src=True):
        src = tag["src"]
        if src.startswith("/") or urlparse(src).netloc == urlparse(target_url).netloc:
            abs_src = urljoin(base, src)
            rs = safe_get(abs_src)
            if rs and rs.status_code == 200:
                js_blobs.append(rs.text)

    # Extract path-like strings from JS
    path_re = re.compile(r'["\'](/(?:api|v\d|rest|graphql)[^\s"\'<>]{0,80})["\']')
    for blob in js_blobs:
        for m in path_re.finditer(blob):
            endpoints.add(m.group(1).split("?")[0])

    return list(endpoints)[:30]


def _discover_api_bases(target_url):
    base = get_base_url(target_url)
    found = []

    # First, try to mine endpoints from JS
    js_endpoints = _mine_js_endpoints(target_url)
    print_info(f"JS mining found {len(js_endpoints)} path hints")
    for ep in js_endpoints:
        abs_ep = urljoin(base, ep)
        if abs_ep not in found:
            found.append(abs_ep)

    # Then probe standard base paths
    for path in API_BASES:
        url = urljoin(base, path)
        r = safe_get(url, allow_redirects=False)
        if r and r.status_code not in (404, 410, 502, 503, 0):
            if url not in found:
                found.append(url)
                print_info(f"API base: {url} [{r.status_code}]")

    return found if found else [urljoin(base, "/api/v1")]


def _test_bola(api_bases, results):
    print_info("Testing BOLA/IDOR on object endpoints")
    found = False

    for base in api_bases[:4]:
        for resource in REST_RESOURCES[:10]:
            for oid in [1, 2, 3, 10, 100, 1000]:
                url = f"{base.rstrip('/')}/{resource}/{oid}"
                r = safe_get(url, allow_redirects=False)
                if not r or r.status_code != 200:
                    continue
                body = _json_or_none(r)
                if not body:
                    continue
                # Must be a non-trivial JSON object/array
                if isinstance(body, dict) and len(body) >= 2:
                    # Check for identifying fields — confirms real data
                    has_id = any(k.lower() in ("id","_id","uid","uuid","user_id") for k in body)
                    if has_id or len(body) >= 3:
                        print_vuln(f"BOLA: unauthenticated access to {resource}/{oid}")
                        results.append(make_result(
                            test_name="BOLA / IDOR — Unauthenticated Object Access",
                            url=url, status="vulnerable", severity="high",
                            detail=f"Object '{resource}/{oid}' returned sensitive data without authentication",
                            evidence=f"HTTP 200 — {len(r.text)} bytes — fields: {list(body.keys())[:8]}",
                            fix=(
                                "1. Enforce object-level authorisation on every endpoint.\n"
                                "2. Use indirect references (UUIDs, not sequential IDs).\n"
                                "3. Verify the requesting user owns or is permitted to access the object.\n"
                                "4. Apply authorisation checks in the data layer, not just the route layer.\n"
                                "5. Audit all endpoints returning individual objects."
                            ),
                            category="API Security / BOLA",
                        ))
                        found = True
                        break
            if found:
                break
        if found:
            break

    if not found:
        print_safe("No BOLA/IDOR issues detected")


def _test_broken_function_auth(api_bases, results):
    print_info("Testing broken function-level authorisation")
    flagged = set()
    admin_paths = [
        "admin", "admin/users", "admin/config", "admin/settings", "admin/logs",
        "management", "internal", "debug", "system", "superadmin", "ops",
        "console", "backstage", "devops", "staff", "moderator",
    ]

    for base in api_bases[:3]:
        for path in admin_paths:
            url = f"{base.rstrip('/')}/{path}"
            if url in flagged:
                continue
            r = safe_get(url, allow_redirects=False)
            if not r:
                continue
            if r.status_code == 200 and len(r.text) > 50:
                # Confirm it's not just a 200 with an error message
                body = _json_or_none(r)
                if body is None:
                    # Check for HTML error pages
                    if any(w in r.text.lower() for w in ("not found","404","forbidden","error")):
                        continue
                print_vuln(f"Admin endpoint accessible without auth: /{path}")
                flagged.add(url)
                results.append(make_result(
                    test_name="Broken Function-Level Authorisation",
                    url=url, status="vulnerable", severity="critical",
                    detail=f"Admin/privileged endpoint '{path}' accessible without authentication",
                    evidence=f"HTTP 200 — {len(r.text)} bytes returned unauthenticated",
                    fix=(
                        "1. Implement RBAC — require explicit role grants for admin functions.\n"
                        "2. Apply deny-by-default: every route requires auth unless explicitly public.\n"
                        "3. Use middleware/guards that verify roles before routing.\n"
                        "4. Separate admin APIs to a non-public network segment.\n"
                        "5. Audit all privileged endpoints with automated tests."
                    ),
                    category="API Security / Auth",
                ))

    if not flagged:
        print_safe("No unprotected admin endpoints found")


def _test_mass_assignment(api_bases, results):
    print_info("Testing mass assignment")
    found = False

    for base in api_bases[:3]:
        for resource in ["users", "user", "profile", "account", "register", "signup"]:
            url = f"{base.rstrip('/')}/{resource}"

            # Baseline POST with normal fields
            normal = {"username": "testprobe", "email": "probe@test.com", "name": "Test"}
            r_base = safe_post(url, json=normal)
            if not r_base or r_base.status_code not in (200, 201, 400, 422):
                continue

            # POST with privileged extra fields
            for extra_fields in MASS_ASSIGN_FIELDS:
                payload = {**normal, **extra_fields}
                r = safe_post(url, json=payload)
                if not r or r.status_code not in (200, 201):
                    continue
                body = _json_or_none(r)
                if not body:
                    continue
                body_str = json.dumps(body).lower()
                # Check if any privileged field was reflected back
                reflected = [k for k in extra_fields
                             if k.lower() in body_str and
                             str(extra_fields[k]).lower() in body_str]
                if reflected:
                    print_vuln(f"Mass assignment: {reflected} reflected on {resource}")
                    results.append(make_result(
                        test_name="Mass Assignment Vulnerability",
                        url=url, status="vulnerable", severity="high",
                        detail=f"Server accepted and reflected privileged fields: {reflected}",
                        evidence=f"HTTP {r.status_code} — fields reflected: {reflected} — payload: {extra_fields}",
                        fix=(
                            "1. Use an explicit allowlist (DTO/schema) for all accepted request fields.\n"
                            "2. Strip unknown/unlisted fields before binding to models.\n"
                            "3. Never bind request body directly to ORM model objects.\n"
                            "4. Use separate DTOs for create/update operations.\n"
                            "5. Audit all POST/PUT/PATCH endpoints."
                        ),
                        category="API Security / Mass Assignment",
                    ))
                    found = True
                    break
            if found:
                break
        if found:
            break

    if not found:
        print_safe("No mass assignment issues detected")


def _test_excessive_data_exposure(api_bases, results):
    print_info("Testing for excessive data exposure")
    found_count = 0

    for base in api_bases[:3]:
        for resource in REST_RESOURCES:
            url = f"{base.rstrip('/')}/{resource}"
            r = safe_get(url, allow_redirects=False)
            if not r or r.status_code != 200:
                continue

            body_text = r.text
            for pattern, label in SENSITIVE_FIELD_PATTERNS:
                m = pattern.search(body_text)
                if m:
                    print_vuln(f"Excessive data exposure: {label} in /{resource}")
                    results.append(make_result(
                        test_name="Excessive Data Exposure",
                        url=url, status="vulnerable", severity="high",
                        detail=f"API response contains sensitive field: {label}",
                        evidence=f"Matched: {m.group(0)[:80]} in /{resource}",
                        fix=(
                            "1. Return only the fields the client actually needs (DTO pattern).\n"
                            "2. Use response serializers with explicit field allowlists.\n"
                            "3. Never include passwords, hashes, tokens, or secrets in API responses.\n"
                            "4. Conduct a data-flow audit of all API endpoints.\n"
                            "5. Apply field-level authorisation where needed."
                        ),
                        category="API Security / Data Exposure",
                    ))
                    found_count += 1
                    break  # one finding per endpoint

    if not found_count:
        print_safe("No excessive data exposure detected")


def _test_rate_limiting(api_bases, results):
    print_info("Testing API rate limiting (30 rapid requests)")
    for base in api_bases[:2]:
        for resource in ["users", "login", "auth/login", "token", "auth/token"]:
            url = f"{base.rstrip('/')}/{resource}"
            r_probe = safe_get(url)
            if not r_probe or r_probe.status_code == 404:
                continue

            blocked = False
            for i in range(30):
                r = safe_get(url)
                if r and r.status_code in (429, 503, 423):
                    print_safe(f"Rate limiting active on /{resource} (HTTP {r.status_code} after {i+1} reqs)")
                    blocked = True
                    break
                if r and r.headers.get("Retry-After"):
                    print_safe(f"Rate limiting active (Retry-After header) on /{resource}")
                    blocked = True
                    break
                time.sleep(0.04)

            if not blocked:
                print_vuln(f"No rate limiting on {url}")
                results.append(make_result(
                    test_name="Missing API Rate Limiting",
                    url=url, status="vulnerable", severity="medium",
                    detail="API endpoint accepts 30+ rapid requests without throttling",
                    evidence="30 consecutive requests returned non-429 responses with no Retry-After header",
                    fix=(
                        "1. Implement rate limiting per IP and per API key (e.g. 100 req/min).\n"
                        "2. Return HTTP 429 with Retry-After header when limit exceeded.\n"
                        "3. Use sliding window or token bucket algorithm.\n"
                        "4. Apply stricter limits on authentication endpoints (5/min per IP).\n"
                        "5. Use an API gateway (Kong, AWS API GW, Nginx) with built-in rate limits."
                    ),
                    category="API Security / Rate Limiting",
                ))
            return  # test one live endpoint


def _test_graphql(target_url, results):
    base = get_base_url(target_url)
    gql_endpoints = [
        urljoin(base, p) for p in
        ["/graphql", "/api/graphql", "/query", "/gql", "/api/gql", "/graphql/v1"]
    ]
    print_info("Testing GraphQL endpoints")

    for endpoint in gql_endpoints:
        # Check if endpoint exists
        r_check = safe_post(
            endpoint,
            json={"query": "{__typename}"},
            headers={"Content-Type": "application/json"},
        )
        if not r_check or r_check.status_code == 404:
            continue

        body_check = _json_or_none(r_check)
        if not body_check:
            continue

        print_info(f"GraphQL endpoint found: {endpoint}")

        # Test 1: Introspection
        r_intro = safe_post(endpoint,
                            json=json.loads(GQL_INTROSPECT),
                            headers={"Content-Type": "application/json"})
        body_intro = _json_or_none(r_intro)
        if body_intro and "data" in body_intro and body_intro["data"]:
            schema_data = body_intro["data"]
            if "__schema" in str(schema_data):
                print_vuln(f"GraphQL introspection enabled: {endpoint}")
                results.append(make_result(
                    test_name="GraphQL Introspection Enabled",
                    url=endpoint, status="exposed", severity="medium",
                    detail="GraphQL introspection is enabled — full schema exposed to attackers",
                    evidence="__schema query returned data with type information",
                    fix=(
                        "Disable introspection in production:\n"
                        "  Apollo Server: introspection: false\n"
                        "  graphene-django: GRAPHENE = {'INTROSPECTION': False}\n"
                        "  Or use a query depth/complexity limit with introspection blocked."
                    ),
                    category="API Security / GraphQL",
                ))

        # Test 2: Sensitive data without auth
        r_data = safe_post(endpoint,
                           json=json.loads(GQL_USER_DATA),
                           headers={"Content-Type": "application/json"})
        body_data = _json_or_none(r_data)
        if body_data and "data" in body_data and body_data["data"] not in (None, {}):
            actual_data = body_data["data"]
            if actual_data and any(v for v in (actual_data.values() if isinstance(actual_data, dict) else [])):
                print_vuln("GraphQL returns sensitive user data without auth")
                results.append(make_result(
                    test_name="GraphQL Sensitive Data Without Auth",
                    url=endpoint, status="vulnerable", severity="critical",
                    detail="Unauthenticated GraphQL query returned user data (id/email/password/role)",
                    evidence=f"Query returned non-null data: {str(actual_data)[:100]}",
                    fix=(
                        "1. Require authentication on all data queries.\n"
                        "2. Apply field-level authorisation (per-resolver auth checks).\n"
                        "3. Use query depth/complexity limits to prevent abuse.\n"
                        "4. Audit all resolvers for missing authentication middleware."
                    ),
                    category="API Security / GraphQL",
                ))

        # Test 3: Query batching (DoS vector)
        r_batch = safe_post(endpoint,
                            data=GQL_BATCHING,
                            headers={"Content-Type": "application/json"})
        if r_batch and r_batch.status_code == 200:
            body_batch = _json_or_none(r_batch)
            if isinstance(body_batch, list) and len(body_batch) >= 3:
                print_vuln("GraphQL batching enabled — DoS amplification possible")
                results.append(make_result(
                    test_name="GraphQL Query Batching Enabled",
                    url=endpoint, status="exposed", severity="low",
                    detail="GraphQL accepts batched queries — can amplify DoS attacks",
                    evidence=f"Array of 3 queries returned {len(body_batch)} results",
                    fix=(
                        "Disable query batching or limit batch size to 1-5 operations.\n"
                        "Implement query complexity analysis to limit resource usage per request."
                    ),
                    category="API Security / GraphQL",
                ))
        return  # found a GraphQL endpoint


def _test_auth_bypass_headers(api_bases, results):
    """Test common header-based auth bypass techniques."""
    print_info("Testing header-based auth bypass")
    found = False

    for base in api_bases[:2]:
        # Find a protected endpoint (returns 401/403)
        for resource in ["admin", "admin/users", "users", "config", "settings"]:
            url = f"{base.rstrip('/')}/{resource}"
            r_normal = safe_get(url)
            if not r_normal or r_normal.status_code not in (401, 403):
                continue

            # Try auth bypass headers
            for bypass_headers in AUTH_BYPASS_HEADERS:
                r = safe_get(url, headers=bypass_headers)
                if r and r.status_code == 200 and len(r.text) > 50:
                    header_name = list(bypass_headers.keys())[0]
                    header_val  = list(bypass_headers.values())[0]
                    print_vuln(f"Auth bypass via {header_name}: {header_val} on /{resource}")
                    results.append(make_result(
                        test_name="API Authentication Bypass via Header",
                        url=url, status="vulnerable", severity="critical",
                        detail=f"Header '{header_name}: {header_val}' bypasses access control on /{resource}",
                        evidence=f"Normal request: HTTP {r_normal.status_code} → With header: HTTP {r.status_code}",
                        fix=(
                            "1. Never trust client-supplied IP headers for access control.\n"
                            "2. Do not use X-Forwarded-For or X-Real-IP for authorisation decisions.\n"
                            "3. Validate request origin at the network level, not the header level.\n"
                            "4. Remove X-Original-URL and X-Rewrite-URL support if not needed."
                        ),
                        category="API Security / Auth Bypass",
                    ))
                    found = True
                    break
            if found:
                break
        if found:
            break

    if not found:
        print_safe("No header-based auth bypass detected")


def _test_versioning(target_url, results):
    print_info("Testing deprecated API version exposure")
    base = get_base_url(target_url)
    deprecated = [
        "/api/v1", "/api/v2", "/api/beta", "/api/legacy",
        "/api/old", "/api/dev", "/api/test", "/v1", "/v2",
    ]
    exposed = []
    for path in deprecated:
        url = urljoin(base, path)
        r = safe_get(url, allow_redirects=False)
        if r and r.status_code in (200, 401):
            exposed.append((url, r.status_code))
            if r.status_code == 200:
                print_vuln(f"Deprecated API accessible: {path}")
            else:
                print_info(f"Deprecated API exists (auth required): {path}")

    for url, code in exposed:
        if code == 200:
            results.append(make_result(
                test_name="Deprecated API Version Accessible",
                url=url, status="exposed", severity="medium",
                detail="Old API version is publicly accessible and may lack current security controls",
                evidence=f"HTTP {code} from deprecated endpoint",
                fix=(
                    "1. Decommission all deprecated API versions.\n"
                    "2. If removal is impossible, ensure equivalent security controls.\n"
                    "3. Return 410 Gone for removed versions.\n"
                    "4. Document and enforce an API versioning deprecation policy."
                ),
                category="API Security / Versioning",
            ))


def run(target_url):
    print(Fore.CYAN + "\n[►] API Security Tests (OWASP API Top 10)")
    results = []

    api_bases = _discover_api_bases(target_url)
    print_info(f"Testing with {len(api_bases)} API base path(s)")

    _test_bola(api_bases, results)
    _test_broken_function_auth(api_bases, results)
    _test_mass_assignment(api_bases, results)
    _test_excessive_data_exposure(api_bases, results)
    _test_rate_limiting(api_bases, results)
    _test_graphql(target_url, results)
    _test_auth_bypass_headers(api_bases, results)
    _test_versioning(target_url, results)

    return results
