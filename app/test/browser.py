"""Disposable Chromium smoke test. Run python test/browser.py in the app directory.

Requires a Ruby bundle, Angie, Chromium, Python Playwright, and local Tabler assets.
Starts listeners on test ports. Run only on a development machine or in isolated CI.
"""
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = "https://127.0.0.1:18444"
PASSWORD = secrets.token_urlsafe(24)


def setup_sockets(env, cwd="."):
    if not env.get("YSNP_CONTAINER"):
        try:
            with socket.socket(socket.AF_UNIX):
                pass
        except PermissionError:
            shim = (Path(cwd) / "test/setup_pair.rb").resolve()
            env["RUBYOPT"] = (env.get("RUBYOPT", "") + f" -r{shim}").strip()
            return socket.socketpair()
    return None, None


def setup_token(env, client, log, cwd=None):
    result = subprocess.run(["ruby", "bin/ysnp", "setup-token"], env=env, stdin=client,
                            capture_output=True, text=True, check=True, timeout=10, cwd=cwd)
    token = result.stdout.strip()
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token) and "10 minutes" in result.stderr
    assert "docker compose exec gate ruby bin/ysnp setup-token" in log.read_text()
    assert token not in log.read_text() and "One-time setup token:" not in log.read_text()
    return token


def one_time_password(secret, offset):
    # Independent reference for the Ruby verifier.
    import base64
    import hmac
    counter = (int(time.time()) + offset) // 30
    mac = hmac.digest(base64.b32decode(secret), counter.to_bytes(8, "big"), "sha1")
    start = mac[-1] & 15
    value = int.from_bytes(mac[start:start+4], "big") & 0x7fffffff
    return f"{value % 1000000:06d}"


def confirm_action(page, code=None):
    dialog = page.locator("#credential-dialog")
    dialog.wait_for(state="visible")
    assert page.url.startswith(BASE + "/")
    dialog.locator("#credential-password").fill(PASSWORD)
    if code:
        dialog.locator("#credential-code").fill(code)
    with page.expect_navigation(wait_until="domcontentloaded"):
        dialog.locator("[value=accept]").click()


def check_list_position(page):
    page.goto(BASE + "/lists")
    csrf = page.locator("input[name=_csrf]").first.input_value()
    for i in range(25):
        if i % 8 == 0:
            page.wait_for_timeout(5100)  # respect the challenge budget
        proof = page.evaluate("""([password, csrf]) => window.sealAction(
            {path:'/lists', action:'', password, code:''}, csrf)""", [PASSWORD, csrf])
        response = page.request.post(BASE + "/lists", max_redirects=0, form={
            "_confirmation": proof,
            "_csrf": csrf, "name": f"Office {i}" if i else "Other", "type": "addresses",
            "entries": f"192.0.2.{i + 1}", "enabled": "1"
        })
        assert response.status == 303
    page.goto(BASE + "/lists")
    page.fill("[data-filter]", "Office")
    page.click('button[title="Sort by Name"]')
    row = page.locator("tr[data-row]").filter(has_text="Office 12")
    row.evaluate("el => el.scrollIntoView({block:'center', behavior:'instant'})")
    assert page.evaluate("window.scrollY") > 0
    top = row.bounding_box()["y"]
    row.locator("a").click()
    page.fill("#list-editor [name=name]", "Office 12 updated")
    page.click("#list-editor button[type=submit]")
    confirm_action(page)
    page.wait_for_url(BASE + "/lists?saved=1")
    assert "Office 12 updated" in row.inner_text()
    assert abs(row.bounding_box()["y"] - top) <= 1
    row.locator("[data-confirm]").click()
    page.click("#action-dialog [value=accept]")
    confirm_action(page)
    row.wait_for(state="detached")
    following = page.locator("tr[data-row]").filter(has_text="Office 11")
    assert abs(following.bounding_box()["y"] - top) <= 1
    assert page.input_value("[data-filter]") == "Office"
    assert page.locator("tr[data-row]:visible").count() == 23
    assert page.locator("th[aria-sort=descending]").inner_text().lower() == "name"
    page.goto(BASE + "/lists")
    assert page.input_value("[data-filter]") == "" and page.evaluate("window.scrollY") == 0
    print("PASS list position, filter and sort after edit and deletion, fresh navigation")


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
        assert "10 minutes" in page.locator("body").inner_text()
        assert "docker compose" not in page.content() and token not in page.content()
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
        second_recovery = page.locator("#recovery-codes li").nth(1).text_content()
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
        used_step = int(time.time()) // 30 + 1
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

        # A regular proxy must never receive the management cookies. Switch
        # to the explicit local destination and exercise the full sign-in.
        page.goto(BASE + "/hosts/new")
        page.fill("#f-name", "Local console")
        page.fill("#f-domains", "localhost")
        page.select_option("#f-scheme", "https")
        page.fill("#f-port", "81")
        page.locator("#console-port-hint").wait_for()
        page.select_option("#f-type", "management")
        assert not page.locator("#f-target").is_visible()
        page.get_by_role("button", name="Save changes").click()
        while int(time.time()) // 30 < used_step:
            page.wait_for_timeout(250)
        confirm_action(page, one_time_password(secret, 30))
        page.wait_for_url(BASE + "/hosts?saved=1")
        site = "https://localhost:18091"
        visitor = browser.new_context(ignore_https_errors=True)
        proxy = visitor.new_page()
        proxy.set_default_timeout(10000)
        proxy.goto(site + "/")
        proxy.wait_for_url(site + "/login")
        proxy.fill("#username", "test-admin")
        proxy.fill("#password", PASSWORD)
        with proxy.expect_response("**/login/challenge") as challenge:
            proxy.click("button[type=submit]")
        assert challenge.value.status == 200
        proxy.wait_for_url(site + "/_gate/verify")
        assert visitor.request.get(site + "/", max_redirects=0).status == 303
        proxy.fill("#code", second_recovery)
        proxy.click("button[type=submit]")
        proxy.wait_for_url(site + "/")
        assert visitor.request.get(site + "/_gate/tabler.min.css").status == 200
        for path in ("/api/tokens", "/metrics", "/_gate/setup"):
            assert visitor.request.get(site + path, max_redirects=0).status == 404
        proxy.locator('form[action="/_gate/logout"] button').click()
        proxy.wait_for_url(site + "/login")
        assert visitor.request.get(site + "/", max_redirects=0).status == 303
        print("PASS management host, encrypted sign-in, TOTP, assets, private endpoints and logout")
        assert not errors, errors
        browser.close()


def run():
    # The disposable Angie listeners below are IPv4-only.
    os.environ.setdefault("NODE_OPTIONS", "--dns-result-order=ipv4first")
    assert Path("public/tabler.min.css").exists(), "Install local Tabler assets first"
    with tempfile.TemporaryDirectory() as folder:
        env = dict(os.environ, DATA=folder, YSNP_DISABLE_UPDATE_CHECK="1", NRG_STATUS_PORT="18889",
                   NRG_PUMA_PORT="18888", NRG_PUBLIC_PORT="18887", NRG_CHECK_PORT="18886",
                   NRG_ADMIN_PORT="18444", NRG_METRICS_PORT="18092", NRG_HTTP_PORT="18090", NRG_HTTPS_PORT="18091", NRG_IPV6="0")
        if env.get("YSNP_CONTAINER"):
            env.pop("NRG_PUBLIC_PORT")
            env.pop("NRG_CHECK_PORT")
        log = Path(folder) / "process.log"
        listener, client = setup_sockets(env)
        with log.open("wb") as out:
            server = subprocess.Popen(["/bin/sh", "bin/supervise", "ruby"],
                                      env=env, stdin=listener, stdout=out, stderr=out, start_new_session=True)
        try:
            for _ in range(150):
                if server.poll() is not None:
                    raise RuntimeError("Server exited")
                if "Ruby: management and isolated portal started" in log.read_text():
                    token = setup_token(env, client, log)
                    smoke(token)
                    assert token not in log.read_text()
                    break
                time.sleep(0.1)
            else:
                raise TimeoutError("Server did not start")
        except Exception:
            print(re.sub(r"[A-Za-z0-9_-]{43,}", "[omitted]", log.read_text()))
            raise
        finally:
            if client:
                client.close()
                listener.close()
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(server.pid, signal.SIGKILL)
                    server.wait()


if __name__ == "__main__":
    run()
