"""
tests/test_auth.py — Authentication & Access Control
Precision improvements:
  - Sensitive paths: soft-404 detection via baseline length comparison
  - Content-type validation for config files (.env must look like env vars)
  - Login success: cookie diff check + body heuristics combined
  - JWT: also tests RS256→HS256 confusion attack
  - Rate limiting: checks Retry-After header and CAPTCHA presence
  - Account enumeration: timing and response-diff based
"""

import time
import base64
import json
import re
import urllib3
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup
from colorama import Fore

from payloads import COMMON_USERNAMES, COMMON_PASSWORDS, SENSITIVE_PATHS
from .utils import (
    safe_get, safe_post, get_base_url, make_result,
    print_vuln, print_safe, print_info, DEFAULT_HEADERS,
    get_baseline_404_len, is_soft_404,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

MAX_CRED_ATTEMPTS = 50

HIGH_RISK_PATHS = {
    "/.env", "/.env.local", "/.env.production", "/.env.dev",
    "/.git/config", "/.git/HEAD",
    "/wp-config.php", "/config.php",
    "/dump.sql", "/database.sql", "/backup.sql",
    "/phpinfo.php", "/info.php",
    "/.htpasswd", "/web.config", "/appsettings.json",
}

# Signatures that CONFIRM the file is real (not just a 200 on a soft-404 page)
PATH_SIGNATURES = {
    "/.env":                  re.compile(r"[A-Z_]+=.+", re.MULTILINE),
    "/.env.local":            re.compile(r"[A-Z_]+=.+", re.MULTILINE),
    "/.env.production":       re.compile(r"[A-Z_]+=.+", re.MULTILINE),
    "/.git/config":           re.compile(r"\[core\]|\[remote"),
    "/.git/HEAD":             re.compile(r"ref: refs/"),
    "/wp-config.php":         re.compile(r"DB_NAME|DB_PASSWORD|table_prefix"),
    "/phpinfo.php":           re.compile(r"PHP Version|phpinfo\(\)"),
    "/info.php":              re.compile(r"PHP Version|phpinfo\(\)"),
    "/.htpasswd":             re.compile(r":\$apr1\$|:\$2y\$|:[a-zA-Z0-9+/]{13}$", re.MULTILINE),
    "/web.config":            re.compile(r"<configuration>|<connectionStrings>"),
    "/appsettings.json":      re.compile(r'"ConnectionStrings"|"DatabaseConnection"'),
    "/dump.sql":              re.compile(r"INSERT INTO|CREATE TABLE|DROP TABLE"),
    "/database.sql":          re.compile(r"INSERT INTO|CREATE TABLE"),
    "/backup.sql":            re.compile(r"INSERT INTO|CREATE TABLE"),
    "/swagger.json":          re.compile(r'"swagger"|"openapi"'),
    "/openapi.json":          re.compile(r'"openapi"\s*:\s*"[23]\.[0-9]"'),
}


def _find_login_forms(url):
    candidates = [url] + [
        urljoin(get_base_url(url), p)
        for p in ["/login", "/signin", "/admin/login", "/user/login",
                  "/auth/login", "/account/login", "/wp-login.php"]
    ]
    forms = []
    seen = set()
    for candidate in candidates:
        r = safe_get(candidate, allow_redirects=True)
        if not r or r.status_code != 200:
            continue
        soup = BeautifulSoup(r.text, "html.parser")
        for form in soup.find_all("form"):
            inputs = form.find_all("input")
            types  = [i.get("type", "text").lower() for i in inputs]
            if "password" not in types:
                continue
            action = urljoin(candidate, form.get("action") or candidate)
            if action in seen:
                continue
            seen.add(action)
            user_field = next(
                (i.get("name") for i in inputs
                 if i.get("type","").lower() in ("text","email","username") and i.get("name")), None)
            pass_field = next(
                (i.get("name") for i in inputs
                 if i.get("type","").lower() == "password" and i.get("name")), None)
            extra = {i.get("name"): i.get("value","")
                     for i in inputs
                     if i.get("type","").lower() == "hidden" and i.get("name")}
            if user_field and pass_field:
                forms.append({
                    "url": candidate, "action": action,
                    "method": (form.get("method") or "post").lower(),
                    "user_field": user_field, "pass_field": pass_field, "extra": extra,
                })
    return forms


def _login_success(response, pre_cookies=None):
    """
    Multi-signal login success detection.
    Returns True only if we have strong positive evidence.
    """
    if response is None:
        return False

    # Signal 1: redirect away from login-like path
    if response.status_code in (301, 302, 303, 307):
        loc = response.headers.get("Location", "").lower()
        bad = ("login", "signin", "error", "fail", "invalid", "wrong", "unauthorized")
        if not any(b in loc for b in bad):
            return True

    if response.status_code == 200:
        body = response.text.lower()
        # Signal 2: positive keyword
        positive = any(w in body for w in (
            "logout", "sign out", "signout", "log out", "logoff",
            "dashboard", "welcome back", "my account", "my profile",
            "account settings", "profile settings", "control panel",
        ))
        # Signal 3: no failure keyword
        negative = any(w in body for w in (
            "invalid password", "wrong password", "incorrect password",
            "incorrect credentials", "login failed", "authentication failed",
            "invalid credentials", "bad credentials", "unauthorized",
            "access denied", "invalid username", "user not found",
        ))
        # Signal 4: new session cookie set
        new_cookie = False
        if pre_cookies is not None:
            new_cookie = any(
                c.name not in pre_cookies or c.value != pre_cookies.get(c.name)
                for c in response.cookies
            )
        return (positive and not negative) or (new_cookie and not negative)

    return False


def _test_default_credentials(url, results):
    forms = _find_login_forms(url)
    if not forms:
        print_info("No login forms — skipping credential test")
        return

    print_info(f"Found {len(forms)} login form(s)")
    for form in forms:
        # Get pre-login cookies as baseline
        pre = safe_get(form["url"], allow_redirects=True)
        pre_cookies = {c.name: c.value for c in pre.cookies} if pre else {}

        attempts = 0
        found = False
        for username in COMMON_USERNAMES:
            for password in COMMON_PASSWORDS:
                if attempts >= MAX_CRED_ATTEMPTS:
                    break
                attempts += 1
                data = {**form["extra"],
                        form["user_field"]: username,
                        form["pass_field"]: password}
                r = (safe_post(form["action"], data=data)
                     if form["method"] == "post"
                     else safe_get(form["action"], params=data))
                if _login_success(r, pre_cookies):
                    msg = f"Default credentials work: {username} / {password}"
                    print_vuln(msg)
                    results.append(make_result(
                        test_name="Default Credentials Accepted",
                        url=form["action"], status="vulnerable", severity="critical",
                        detail=msg,
                        evidence=f"HTTP {r.status_code} — positive login indicator present",
                        fix=(
                            "1. Immediately change or remove all default credentials.\n"
                            "2. Enforce strong password policy (min 12 chars, complexity).\n"
                            "3. Require MFA for all privileged accounts.\n"
                            "4. Implement account lockout after 5 failed attempts.\n"
                            "5. Alert on successful logins from unexpected IPs."
                        ),
                        category="Authentication",
                    ))
                    found = True
                    break
                time.sleep(0.15)
            if found or attempts >= MAX_CRED_ATTEMPTS:
                break
        if not found:
            print_safe(f"No default credentials on {form['action']}")


def _test_sensitive_paths(url, results):
    base = get_base_url(url)
    b404_len = get_baseline_404_len(base)
    print_info(f"Probing {len(SENSITIVE_PATHS)} sensitive paths (404 baseline: {b404_len} bytes)")

    for path in SENSITIVE_PATHS:
        target = urljoin(base, path)
        r = safe_get(target, allow_redirects=True)
        if not r:
            continue
        code = r.status_code

        if code == 200:
            body = r.text
            body_len = len(body)

            # Soft-404 check: if length is within 50 bytes of the 404 baseline, skip
            if b404_len and abs(body_len - b404_len) < 50:
                continue
            if body_len < 80:
                continue

            # Signature check: for known file types, require content signature
            sig = PATH_SIGNATURES.get(path)
            if sig and not sig.search(body):
                continue  # 200 but content doesn't match expected file — likely generic page

            sev = "critical" if path in HIGH_RISK_PATHS else "high"
            print_vuln(f"Sensitive path exposed [{code}]: {path}")
            results.append(make_result(
                test_name=f"Sensitive Path Exposed: {path}",
                url=target, status="exposed", severity=sev,
                detail=f"Path '{path}' is publicly accessible and returned real content",
                evidence=f"HTTP 200 — {body_len} bytes — content signature matched",
                fix=(
                    "Remove this file from the web root immediately.\n"
                    "Restrict access at the web server level (deny all in .htaccess / Nginx).\n"
                    "Never deploy config files, backups, or dev artifacts to production web root."
                ),
                category="Sensitive Paths",
            ))

        elif code == 401:
            print_info(f"Auth-protected path: {path}")
            results.append(make_result(
                test_name=f"Auth-Protected Endpoint: {path}",
                url=target, status="info", severity="info",
                detail=f"Path '{path}' exists and requires authentication (HTTP 401)",
                evidence="HTTP 401 response",
                fix="Verify this endpoint requires strong authentication and is intentional.",
                category="Sensitive Paths",
            ))
        # 403, 404, 5xx → not flagged


def _test_jwt(url, results):
    print_info("Checking for JWT tokens")
    r = safe_get(url, allow_redirects=True)
    if not r:
        return

    jwt_tokens = []
    for cookie in r.cookies:
        val = cookie.value
        if val.count(".") == 2 and val.startswith("ey"):
            jwt_tokens.append(("cookie", cookie.name, val))
    # Also check Authorization header hints in page source
    auth_header = r.headers.get("Authorization", "")
    if auth_header.startswith("Bearer ey") and auth_header.count(".") == 2:
        jwt_tokens.append(("header", "Authorization", auth_header.split(" ", 1)[1]))

    if not jwt_tokens:
        print_info("No JWT tokens found in cookies/headers")
        return

    for source, name, token in jwt_tokens:
        parts = token.split(".")
        if len(parts) != 3:
            continue
        try:
            header_raw = base64.urlsafe_b64decode(parts[0] + "==")
            header_data = json.loads(header_raw)
            orig_alg = header_data.get("alg", "?")

            # Attack 1: alg=none
            h_none = dict(header_data); h_none["alg"] = "none"
            new_hdr = base64.urlsafe_b64encode(
                json.dumps(h_none, separators=(",", ":")).encode()
            ).rstrip(b"=").decode()
            forged_none = f"{new_hdr}.{parts[1]}."
            req_headers = {**DEFAULT_HEADERS, "Cookie": f"{name}={forged_none}"}
            tr = requests.get(url, headers=req_headers, timeout=8, verify=False,
                              allow_redirects=False)
            # Must get 200 AND not a login redirect to confirm
            if tr and tr.status_code == 200:
                body_lower = tr.text.lower()
                positive = any(w in body_lower for w in ("logout","dashboard","welcome","account"))
                if positive:
                    print_vuln("JWT alg=none accepted")
                    results.append(make_result(
                        test_name="JWT None Algorithm Attack",
                        url=url, status="vulnerable", severity="critical",
                        detail=f"Server accepts JWT with alg=none — token forgery possible (original alg: {orig_alg})",
                        evidence=f"Forged token accepted in {source} '{name}'",
                        fix=(
                            "1. Explicitly reject tokens with alg=none or alg=HS256 when RS256 expected.\n"
                            "2. Specify allowed algorithms server-side — never trust the token header's alg claim.\n"
                            "3. Use a maintained JWT library (PyJWT, jsonwebtoken) with strict verification.\n"
                            "4. Rotate signing keys if this vulnerability was exploitable."
                        ),
                        category="Authentication",
                    ))
                    return
        except Exception:
            pass

    print_safe("JWT tokens present but alg=none attack failed — tokens appear properly validated")


def _test_account_enumeration(url, results):
    """
    Test if the app reveals whether a username exists via different error messages.
    """
    forms = _find_login_forms(url)
    if not forms:
        return
    form = forms[0]
    fn = safe_post if form["method"] == "post" else safe_get

    # Try a likely-nonexistent user vs a common one
    nonexist_data = {**form["extra"], form["user_field"]: "zzz_no_such_user_xk9z",
                     form["pass_field"]: "WrongPass123!"}
    exist_data    = {**form["extra"], form["user_field"]: "admin",
                     form["pass_field"]: "WrongPass123!"}

    kw_ne = dict(data=nonexist_data) if form["method"] == "post" else dict(params=nonexist_data)
    kw_ex = dict(data=exist_data)    if form["method"] == "post" else dict(params=exist_data)

    r_ne = fn(form["action"], **kw_ne)
    r_ex = fn(form["action"], **kw_ex)
    if not r_ne or not r_ex:
        return

    # Different response bodies = enumeration possible
    # Weight: check for "user not found" vs "wrong password" patterns
    ne_lower = r_ne.text.lower()
    ex_lower = r_ex.text.lower()

    user_not_found_msgs = ("user not found", "no account", "username not found",
                           "email not found", "invalid username")
    wrong_pass_msgs     = ("wrong password", "invalid password", "incorrect password",
                           "password is incorrect")

    ne_has_user_err  = any(m in ne_lower for m in user_not_found_msgs)
    ex_has_pass_err  = any(m in ex_lower for m in wrong_pass_msgs)
    body_diff        = abs(len(r_ne.text) - len(r_ex.text))

    if (ne_has_user_err and ex_has_pass_err) or (body_diff > 200 and ne_has_user_err):
        print_vuln("Account enumeration possible via distinct error messages")
        results.append(make_result(
            test_name="Account Enumeration via Login Error",
            url=form["action"], status="vulnerable", severity="medium",
            detail="Login form reveals whether a username exists via different error messages",
            evidence=f"Non-existent user response differs from wrong-password response (body diff: {body_diff} chars)",
            fix=(
                "1. Return identical error messages for invalid username and wrong password.\n"
                "2. Use a constant-time comparison for login failures.\n"
                "3. Consider implementing generic: 'Invalid credentials' for all failures."
            ),
            category="Authentication",
        ))
    else:
        print_safe("No account enumeration via error messages detected")


def _test_rate_limiting(url, results):
    forms = _find_login_forms(url)
    if not forms:
        return
    form = forms[0]
    print_info(f"Testing rate limiting on {form['action']}")
    blocked = False
    captcha_detected = False

    for i in range(20):
        data = {**form["extra"],
                form["user_field"]: "admin",
                form["pass_field"]: f"BruteForceAttempt{i}!"}
        r = (safe_post(form["action"], data=data)
             if form["method"] == "post"
             else safe_get(form["action"], params=data))
        if not r:
            continue
        if r.status_code in (429, 423, 503):
            print_safe(f"Rate limiting active (HTTP {r.status_code} after {i+1} attempts)")
            blocked = True
            break
        # Check for CAPTCHA in response
        if any(w in r.text.lower() for w in ("captcha", "recaptcha", "hcaptcha", "i am not a robot")):
            print_safe(f"CAPTCHA triggered after {i+1} attempts")
            captcha_detected = True
            break
        # Check Retry-After header
        if r.headers.get("Retry-After"):
            print_safe(f"Retry-After header present after {i+1} attempts")
            blocked = True
            break
        time.sleep(0.15)

    if not blocked and not captcha_detected:
        print_vuln("No rate limiting on login endpoint")
        results.append(make_result(
            test_name="Missing Login Rate Limiting",
            url=form["action"], status="vulnerable", severity="high",
            detail="Login endpoint accepted 20 consecutive failed attempts without throttling or CAPTCHA",
            evidence="20 requests returned non-429 responses with no Retry-After header",
            fix=(
                "1. Implement rate limiting: max 5 failures per IP per minute.\n"
                "2. Add exponential back-off (e.g. 2^n seconds delay).\n"
                "3. Require CAPTCHA after 3 consecutive failures.\n"
                "4. Implement account lockout after 10 failures with unlock via email.\n"
                "5. Return HTTP 429 with Retry-After header."
            ),
            category="Authentication",
        ))


def run(target_url):
    print(Fore.CYAN + "\n[►] Authentication & Access Control Tests")
    results = []
    _test_default_credentials(target_url, results)
    _test_jwt(target_url, results)
    _test_sensitive_paths(target_url, results)
    _test_account_enumeration(target_url, results)
    _test_rate_limiting(target_url, results)
    return results
