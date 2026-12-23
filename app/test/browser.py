"""Disposable Chromium smoke test. Run python test/browser.py in the app directory.

Requires a Ruby bundle, Nginx, Chromium, Python Playwright, and local Tabler assets.
Starts listeners on test ports. Run only on a development machine or in isolated CI.
"""
import os
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = "https://127.0.0.1:18444"
PASSWORD = secrets.token_urlsafe(24)


def one_time_password(secret, offset):
    return subprocess.check_output(
        ["bundle", "exec", "ruby", "-rrotp", "-e",
         "print ROTP::TOTP.new(STDIN.read).at(Time.now.to_i + Integer(ARGV[0]))", str(offset)],
        input=secret, text=True
    )


def smoke(token):
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        context = browser.new_context(ignore_https_errors=True, timezone_id="Europe/Vienna")
        page = context.new_page()
        page.set_default_timeout(6000)
        posts, errors = [], []

        def observe(request):
            if request.method == "POST":
                posts.append(request.post_data or "")

        page.on("request", observe)
        page.on("pageerror", lambda exc: errors.append(type(exc).__name__))
        page.goto(BASE + "/")
        page.wait_for_url(BASE + "/_gate/setup")
        assert not page.locator('[name=management_domain]').count()
        assert page.locator('#password').get_attribute('minlength') == '10'
        page.fill("#token", token)
        page.fill("#username", "test-admin")
        page.fill("#password", PASSWORD)
        page.fill("#confirm", PASSWORD)
        page.check("input[name=totp]")
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/_gate/verify")
        secret = page.locator("details code").text_content()
        page.fill("#code", one_time_password(secret, 0))
        page.click("button[type=submit]")
        page.locator("#recovery-codes").wait_for()
        assert page.locator("#recovery-codes li").count() == 8
        recovery = page.locator("#recovery-codes li").first.text_content()
        page.get_by_text("Continue", exact=True).click()
        page.wait_for_url(BASE + "/")
        assert "test-admin" in page.locator("body").inner_text()
        assert page.goto(BASE + "/_gate/setup").url == BASE + "/"
        page.goto(BASE + "/_gate/account")
        page.get_by_text("Sign out all sessions").click()
        page.wait_for_url(BASE + "/login")
        page.fill("#username", "test-admin")
        page.fill("#password", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/_gate/verify")
        # A pending login must not authorize the administration panel.
        assert context.request.get(BASE + "/", max_redirects=0).status == 303
        page.fill("#code", one_time_password(secret, 30))
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")
        assert context.request.get(BASE + "/", max_redirects=0).status == 200
        page.goto(BASE + "/_gate/account")
        page.get_by_text("Sign out all sessions").click()
        page.wait_for_url(BASE + "/login")
        page.fill("#username", "test-admin")
        page.fill("#password", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/_gate/verify")
        page.fill("#code", recovery)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")
        assert posts and not any(PASSWORD in data or token in data or recovery in data for data in posts)
        assert not errors, errors
        print("PASS encrypted setup, TOTP enrollment, recovery, revocation, pending session, sign-in")
        browser.close()


def run():
    # The disposable Nginx listeners below are IPv4-only.
    os.environ.setdefault("NODE_OPTIONS", "--dns-result-order=ipv4first")
    assert Path("public/tabler.min.css").exists(), "Install local Tabler assets first"
    with tempfile.TemporaryDirectory() as folder:
        env = dict(os.environ, DATA=folder, YSNP_DISABLE_UPDATE_CHECK="1", NRG_STATUS_PORT="18889", NRG_PUMA_PORT="18888", NRG_PUBLIC_PORT="18887",
                   NRG_ADMIN_PORT="18444", NRG_METRICS_PORT="18092", NRG_HTTP_PORT="18090", NRG_HTTPS_PORT="18091", NRG_IPV6="0")
        if env.get("YSNP_CONTAINER"):
            env.pop("NRG_PUBLIC_PORT")
        log = Path(folder) / "process.log"
        with log.open("wb") as out:
            server = subprocess.Popen(["bundle", "exec", "ruby", "bin/start"],
                                      env=env, stdout=out, stderr=out, start_new_session=True)
        try:
            for _ in range(150):
                matched = re.search(r"One-time setup token: (\S+)", log.read_text())
                if server.poll() is not None:
                    raise RuntimeError("Server exited")
                if matched:
                    time.sleep(0.7)
                    smoke(matched.group(1))
                    break
                time.sleep(0.1)
            else:
                raise TimeoutError("Server did not start")
        except Exception:
            print(re.sub(r"One-time setup token: \S+", "Token omitted", log.read_text()))
            raise
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(server.pid, signal.SIGKILL)
                    server.wait()


if __name__ == "__main__":
    run()
