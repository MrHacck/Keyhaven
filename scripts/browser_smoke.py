"""Exercise a fresh local installation and a browser-provided virtual passkey."""

import argparse
import email
import email.policy
import http.client
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

import pyotp
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def verify_human(page, data_dir):
    # This test owns the temporary local database. Production CAPTCHA is tested separately.
    key = page.locator("input[name=human_token]").input_value().replace("-", "")
    with closing(sqlite3.connect(data_dir / "keyhaven.sqlite3")) as database:
        row = database.execute(
            "SELECT json_extract(data,'$.answer') FROM accounts_flow WHERE id=?", (key,)
        ).fetchone()
    page.get_by_label("Human check").fill(row[0])


def email_code(data_dir):
    newest = max((data_dir / "mail").glob("*.log"), key=lambda file: file.stat().st_mtime_ns)
    letter = email.message_from_bytes(newest.read_bytes(), policy=email.policy.default)
    return re.search(r"code is (\d{8})", letter.get_body(preferencelist=("plain",)).get_content()).group(
        1
    )


def wait_for_server(port, process):
    for _ in range(150):
        if process.poll() is not None:
            raise RuntimeError("Local server failed to start.")
        try:
            with closing(http.client.HTTPConnection("localhost", port, timeout=1)) as conn:
                conn.request("GET", "/static/keyhaven/app.css")
                if conn.getresponse().status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError("Static assets failed the clean-start check.")


def enter_password(page, data_dir, password):
    page.get_by_label("User ID").fill("willow")
    page.get_by_label("Password", exact=True).fill(password)
    verify_human(page, data_dir)
    page.get_by_role("button", name="Continue").click()
    expect(page.get_by_role("heading", name="Verify your sign-in.")).to_be_visible()


def run_flows(browser, origin, data_dir, screenshots):
    pwd = "Moonlight passes over the quiet bridge"
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda err: errors.append(str(err)))
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable", {"enableUI": False})
    authenticator_options = {
        "options": {
            "protocol": "ctap2",
            "transport": "internal",
            "hasResidentKey": True,
            "hasUserVerification": True,
            "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }
    }
    first_device = cdp.send("WebAuthn.addVirtualAuthenticator", authenticator_options)["authenticatorId"]

    page.goto(origin)
    expect(page.get_by_role("heading", name="Welcome back.")).to_be_visible()
    page.evaluate("document.fonts.ready")
    if screenshots:
        page.screenshot(path=screenshots / "desktop.png")
    page.get_by_role("button", name="Sign-in help").click()
    expect(page.get_by_role("dialog")).to_be_visible()
    page.get_by_role("button", name="Close help").click()
    page.get_by_role("button", name="Authenticator", exact=True).click()
    expect(page.get_by_text("Open your authenticator.", exact=True)).to_be_visible()
    page.get_by_role("link", name="Create an account").click()
    page.get_by_label("User ID").fill("willow")
    page.get_by_label("Recovery email").fill("willow@example.invalid")
    page.get_by_label("Password", exact=True).fill(pwd)
    verify_human(page, data_dir)
    page.get_by_role("button", name="Verify email").click()
    expect(page.get_by_role("heading", name="Check your email.")).to_be_visible()
    page.get_by_label("Email code").fill(email_code(data_dir))
    page.get_by_role("button", name="Verify email").click()
    page.get_by_text("Enter a setup key manually").click()
    seed = page.locator(".manual code").inner_text()
    page.get_by_label("Authenticator code").fill(pyotp.TOTP(seed).at(int(time.time()) - 30))
    page.get_by_role("button", name="Connect authenticator").click()
    codes = page.locator(".codes code").all_inner_texts()
    assert len(set(codes)) == 8
    with page.expect_download() as download:
        page.get_by_role("button", name="Download codes").click()
    assert codes[0] in Path(download.value.path()).read_text()
    page.get_by_role("link", name="I’ve saved my codes").click()

    page.get_by_label("Passkey name").fill("Browser security key")
    page.get_by_role("button", name="Add passkey").click()
    expect(page.get_by_text("Browser security key", exact=True)).to_be_visible()
    page.get_by_role("button", name="Sign out", exact=True).click()
    page.get_by_role("button", name="Sign in with a passkey").click()
    expect(page.get_by_role("heading", name="Account security.")).to_be_visible()
    expect(page.get_by_text("Signed in with passkey", exact=True)).to_be_visible()
    # Enroll an independent second authenticator and exercise the stricter policy.
    cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": first_device})
    cdp.send("WebAuthn.addVirtualAuthenticator", authenticator_options)
    page.get_by_label("Passkey name").fill("Backup security key")
    page.get_by_role("button", name="Add passkey").click()
    expect(page.get_by_text("Backup security key", exact=True)).to_be_visible()
    page.get_by_role("button", name="Require passkeys").click()
    expect(page.get_by_text("Passkey-only sign-in enabled", exact=True)).to_be_visible()
    page.get_by_role("button", name="Sign out", exact=True).click()
    page.get_by_label("User ID").fill("willow")
    page.get_by_label("Password", exact=True).fill(pwd)
    verify_human(page, data_dir)
    page.get_by_role("button", name="Continue").click()
    expect(page.get_by_role("alert")).to_contain_text("use your passkey")
    page.get_by_role("button", name="Sign in with a passkey").click()
    expect(page.get_by_role("heading", name="Account security.")).to_be_visible()
    page.get_by_role("button", name="Enable password sign-in").click()
    expect(page.get_by_text("Passkey-only sign-in disabled", exact=True)).to_be_visible()
    if screenshots:
        page.screenshot(path=screenshots / "account.png")

    phone = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
    mobile = phone.new_page()
    mobile.goto(origin)
    assert mobile.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if screenshots:
        mobile.screenshot(path=screenshots / "mobile.png")
    enter_password(mobile, data_dir, pwd)
    mobile.get_by_label("Authenticator or recovery code").fill(pyotp.TOTP(seed).now())
    mobile.get_by_role("button", name="Sign in", exact=True).click()
    expect(mobile.get_by_role("heading", name="Account security.")).to_be_visible()
    page.reload()
    page.once("dialog", lambda dlg: dlg.accept())
    page.get_by_role("button", name="Sign out other sessions").click()
    mobile.reload()
    expect(mobile.get_by_role("heading", name="Welcome back.")).to_be_visible()
    phone.close()

    page.get_by_role("link", name="Reset password").click()
    page.get_by_label("Recovery email").fill("willow@example.invalid")
    verify_human(page, data_dir)
    page.get_by_role("button", name="Send verification code").click()
    page.get_by_label("Email code").fill(email_code(data_dir))
    page.get_by_role("button", name="Verify email").click()
    replacement = "Juniper rain over the midnight station"
    page.get_by_label("New password").fill(replacement)
    page.get_by_label("Authenticator or recovery code").fill(codes[0])
    page.get_by_role("button", name="Reset password").click()
    expect(page.get_by_role("heading", name="Welcome back.")).to_be_visible()
    enter_password(page, data_dir, replacement)
    page.get_by_label("Authenticator or recovery code").fill(codes[1])
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_text("6 unused codes")).to_be_visible()

    page.get_by_role("button", name="Replace app").click()
    page.get_by_text("Enter a setup key manually").click()
    new_seed = page.locator(".manual code").inner_text()
    assert new_seed != seed
    page.get_by_label("Authenticator code").fill(pyotp.TOTP(new_seed).now())
    page.get_by_role("button", name="Connect authenticator").click()
    new_codes = page.locator(".codes code").all_inner_texts()
    assert len(new_codes) == 8 and set(codes).isdisjoint(new_codes)
    page.get_by_role("link", name="I’ve saved my codes").click()
    page.once("dialog", lambda dlg: dlg.accept())
    page.get_by_role("button", name="Remove", exact=True).first.click()
    expect(page.get_by_text("Passkey removed", exact=True)).to_be_visible()
    assert not errors, errors
    ctx.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", help="Path to an existing Chromium binary")
    parser.add_argument("--screenshots", type=Path, help="Optional local screenshot directory")
    options = parser.parse_args()
    if options.screenshots:
        options.screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp, socket.socket() as listener:
        data_dir = Path(temp)
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.close()
        environment = {
            **os.environ,
            "KEYHAVEN_MODE": "local",
            "KEYHAVEN_DATA_DIR": temp,
            "KEYHAVEN_PORT": str(port),
        }
        process = subprocess.Popen([sys.executable, str(ROOT / "serve.py")], cwd=ROOT, env=environment)
        try:
            wait_for_server(port, process)
            with sync_playwright() as automation:
                browser = automation.chromium.launch(executable_path=options.chromium, headless=True)
                run_flows(browser, f"http://localhost:{port}", data_dir, options.screenshots)
                browser.close()
            print(
                "PASS: signup, MFA, recovery download, two passkeys, passkey-only policy and sign-in, mobile login, session revocation, password reset and factor replacement."
            )
        finally:
            process.terminate()
            process.wait(timeout=10)
