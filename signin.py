"""Sign in to the lab's sites through Cloudflare Access and Entra ID.

validate.sh runs this with the Playwright venv (.venv, made by apply.sh).
The Entra sign-in page is a JavaScript application, so unlike the AWS
lab's Cognito form it cannot be driven with curl; a headless Chromium does
what a person's browser would.

One browser context per run, so the sites share Entra's session cookie
the way one person's browser does: the first site asks for the password,
and the next ones should not (single sign-on).

MFA: with security defaults on (the default for a new tenant), Entra
makes every account register an MFA method at its first sign-in, with no
way to skip it. This script registers an authenticator app the way a
person would ("Set up a different authentication app", then "Can't scan
the QR code?" for the secret key), keeps the secret in SIGNIN_TOTP_FILE
(keys/, git-ignored), and from then on types the current 6-digit code
when Entra asks for it. The codes are computed here (RFC 6238), so no
phone and no extra package is involved.

Usage:
    SIGNIN_PASSWORD=... SIGNIN_TOTP_FILE=keys/totp-<id> \\
        python -I signin.py UPN URL [URL ...]

Prints one JSON object per URL, in order:
    url             the site asked for
    result          "page" (the site's page), "denied" (Access refused
                    the account), or "error"
    login_host      host of the sign-in page Access sent the browser to
    password_asked  whether Entra asked for a password on this URL
    mfa             "enrolled" (registered the app now), "code" (typed a
                    code), or "" (neither)
    title, user, proto, backend_tls
                    from the site's page, when result is "page"
    final_url       where the browser ended up
    detail          what went wrong, when result is "error"
"""

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
from urllib.parse import urlparse

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

# ==============================================================================
# ENTRA PAGE ELEMENTS
# ==============================================================================
# The ids Entra's sign-in pages have used for years; text where the newer
# My Sign-Ins registration pages have no stable ids.
# ==============================================================================

EMAIL = 'input[name="loginfmt"]'
PASSWORD = 'input[name="passwd"]'
OTC = 'input[name="otc"]'
OTC_SUBMIT = "#idSubmit_SAOTCC_Continue"
SUBMIT = "#idSIButton9"
KMSI_NO = "#idBtn_Back"
DENIED_TEXT = "That account does not have access"
TIMEOUT_S = 150


# ==============================================================================
# TOTP (RFC 6238): 6 digits, 30-second steps, HMAC-SHA1
# ==============================================================================

def totp(secret, at=None):
    """Return the current 6-digit code for a base32 secret.

    Args:
        secret: The base32 secret key Entra showed, spaces allowed.
        at: Unix time to compute for; now if None.

    Returns:
        str: The code, zero-padded to 6 digits.
    """
    clean = secret.replace(" ", "").upper()
    key = base64.b32decode(clean + "=" * (-len(clean) % 8))
    step = int(time.time() if at is None else at) // 30
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1000000:06d}"


def fresh_code(secret):
    """Return a code with at least 5 seconds left, waiting if needed.

    A code typed in the last seconds of its step can expire on its way.
    """
    if 30 - int(time.time()) % 30 < 5:
        time.sleep(6)
    return totp(secret)


# ==============================================================================
# PAGE HELPERS
# ==============================================================================

def _visible(page, selector):
    """Return True if selector matches a visible element right now."""
    try:
        return page.locator(selector).first.is_visible()
    except PlaywrightError:
        return False


def _text_visible(page, text):
    """Return True if an element with this text is visible right now."""
    try:
        loc = page.get_by_text(text, exact=False)
        return loc.count() > 0 and loc.first.is_visible()
    except PlaywrightError:
        return False


def _click_button(page, name):
    """Click the first button with this accessible name."""
    page.get_by_role("button", name=name).first.click()


def _cell(page, cell_id):
    """Return the text of <td id=cell_id> on a site page, or ""."""
    loc = page.locator(f"td#{cell_id}")
    return loc.first.inner_text().strip() if loc.count() else ""


def enroll(page, totp_file):
    """Register an authenticator app on Entra's My Sign-Ins pages.

    Starts on "Install Microsoft Authenticator" and walks the pages a
    person sees with a third-party app: different app -> Next -> Can't
    scan the QR code? -> read the secret key -> Next -> type a code ->
    Next -> Done. The secret is saved to totp_file (mode 600) before the
    code is sent, so a later run can sign in even if this one stops.

    Args:
        page: The Playwright page, on the registration start page.
        totp_file: Where to keep the secret key.

    Returns:
        str: The secret key.
    """
    page.get_by_text("Set up a different authentication app").first.click()
    page.wait_for_timeout(3000)
    _click_button(page, "Next")
    page.wait_for_timeout(4000)
    page.get_by_text("Can't scan the QR code?").first.click()
    page.wait_for_timeout(3000)
    found = re.search(r"Secret key:?\s*([A-Za-z2-7 ]{16,})",
                      page.inner_text("body"))
    if not found:
        raise RuntimeError("no secret key on the registration page")
    secret = found.group(1).strip().splitlines()[0]
    old = os.umask(0o077)
    try:
        with open(totp_file, "w", encoding="ascii") as fh:
            fh.write(secret + "\n")
    finally:
        os.umask(old)
    _click_button(page, "Next")
    page.wait_for_timeout(3000)
    page.locator("input").first.fill(fresh_code(secret))
    _click_button(page, "Next")
    page.wait_for_timeout(5000)
    if _text_visible(page, "Authenticator app added"):
        _click_button(page, "Done")
    page.wait_for_timeout(3000)
    return secret


# ==============================================================================
# ONE SITE, START TO FINISH
# ==============================================================================

def visit(page, url, upn, password, totp_file):
    """Open url and follow the sign-in through to its end.

    Args:
        page: Playwright page, in the run's single browser context.
        url: The site to open.
        upn: The Entra account to sign in as.
        password: Its password.
        totp_file: The account's authenticator secret, existing or to be.

    Returns:
        dict: The result fields described in the module docstring.
    """
    out = {"url": url, "result": "error", "login_host": "",
           "password_asked": False, "mfa": "", "final_url": "",
           "detail": ""}
    site_host = urlparse(url).hostname
    page.goto(url, wait_until="domcontentloaded")

    typed = {"email": False, "password": False}
    deadline = time.time() + TIMEOUT_S
    while time.time() < deadline:
        page.wait_for_timeout(1000)
        host = urlparse(page.url).hostname or ""
        if os.environ.get("SIGNIN_DEBUG"):
            first = page.inner_text("body").strip().splitlines()[:3]
            print(f"debug: {host} {first}", file=sys.stderr)

        if host == "mysignins.microsoft.com":
            if _text_visible(page, "Set up a different authentication app"):
                enroll(page, totp_file)
                out["mfa"] = "enrolled"
            continue

        if host.endswith("login.microsoftonline.com"):
            out["login_host"] = out["login_host"] or host
            if _visible(page, OTC):
                if not os.path.exists(totp_file):
                    out["detail"] = "Entra wants a code, no secret file"
                    break
                with open(totp_file, encoding="ascii") as fh:
                    secret = fh.read().strip()
                page.fill(OTC, fresh_code(secret))
                page.click(OTC_SUBMIT)
                out["mfa"] = out["mfa"] or "code"
                page.wait_for_timeout(3000)
                continue
            # Entra's sign-in is one page whose panels slide in and out:
            # the email and password fields both stay "visible", so each
            # is filled once per visit, email first.
            if _visible(page, EMAIL) and not typed["email"]:
                typed["email"] = True
                page.fill(EMAIL, upn)
                page.click(SUBMIT)
                page.wait_for_timeout(3000)
                continue
            if _visible(page, PASSWORD) and not typed["password"]:
                typed["password"] = True
                out["password_asked"] = True
                page.fill(PASSWORD, password)
                page.click(SUBMIT)
                page.wait_for_timeout(3000)
                continue
            # "Let's keep your account secure": on to the registration.
            if _text_visible(page, "keep your account secure"):
                _click_button(page, "Next")
                page.wait_for_timeout(5000)
                continue
            # "Stay signed in?": no.
            if _text_visible(page, "Stay signed in?"):
                page.click(KMSI_NO)
                continue
            # Account picker: the session is there, pick the account.
            if _text_visible(page, upn) and _text_visible(page, "Pick an account"):
                page.get_by_text(upn, exact=False).first.click()
            continue

        if host == site_host and page.locator("td#site").count():
            out.update(result="page", title=page.title(),
                       user=_cell(page, "user"), proto=_cell(page, "proto"),
                       backend_tls=_cell(page, "backend_tls"))
            break

        if host.endswith(".cloudflareaccess.com") \
                and DENIED_TEXT in page.content():
            out["result"] = "denied"
            break
    else:
        out["detail"] = f"stopped at {page.url[:80]}"

    out["final_url"] = page.url
    return out


def main():
    """Sign in once and visit every URL on the command line."""
    if len(sys.argv) < 3 or "SIGNIN_PASSWORD" not in os.environ \
            or "SIGNIN_TOTP_FILE" not in os.environ:
        sys.exit("usage: SIGNIN_PASSWORD=... SIGNIN_TOTP_FILE=... "
                 "signin.py UPN URL [URL ...]")
    upn, urls = sys.argv[1], sys.argv[2:]
    password = os.environ["SIGNIN_PASSWORD"]
    totp_file = os.environ["SIGNIN_TOTP_FILE"]

    # validate.sh pins the sites to edge addresses it got from the zone's
    # own name server (SIGNIN_RESOLVE="MAP host ip, MAP host ip"), so a
    # stale local DNS cache cannot send the browser elsewhere.
    args = []
    if os.environ.get("SIGNIN_RESOLVE"):
        args.append(f"--host-resolver-rules={os.environ['SIGNIN_RESOLVE']}")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=args)
        context = browser.new_context(locale="en-US")
        page = context.new_page()
        page.set_default_timeout(30000)
        for url in urls:
            try:
                result = visit(page, url, upn, password, totp_file)
            except (PlaywrightError, RuntimeError) as err:
                result = {"url": url, "result": "error",
                          "detail": str(err).splitlines()[0][:120],
                          "final_url": page.url}
            print(json.dumps(result), flush=True)
        browser.close()


if __name__ == "__main__":
    main()
