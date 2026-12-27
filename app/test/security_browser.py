"""Management screenshot/negative-path smoke test against disposable local Angie."""
import os
import shutil
from pathlib import Path
import browser as harness
from playwright.sync_api import sync_playwright


def smoke(token):
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page(ignore_https_errors=True, viewport={"width": 1440, "height": 1250})
        page.set_default_timeout(12000)
        page.goto(harness.BASE + "/")
        for field, value in [("token", token), ("username", "administrator"), ("password", harness.PASSWORD), ("confirm", harness.PASSWORD)]:
            page.fill("#" + field, value)
        page.click("button[type=submit]")
        page.wait_for_url(harness.BASE + "/")
        out = Path(os.environ["YSNP_SECURITY_SCREENSHOTS"]) if os.getenv("YSNP_SECURITY_SCREENSHOTS") else None
        def screenshot(name):
            if out:
                out.mkdir(parents=True, exist_ok=True)
                page.mouse.move(8, 8)
                page.wait_for_timeout(350)
                page.screenshot(path=str(out / name), animations="disabled")
        assert page.locator('a[href="/confirm"]').count() == 0
        page.goto(harness.BASE + "/hosts/new")
        page.fill("#f-name", "Private application")
        page.fill("#f-domains", "app.example.test")
        page.select_option("#f-scheme", "https")
        page.fill("#f-target", "192.0.2.10")
        page.fill("#f-port", "443")
        page.fill("#f-upstream_tls_name", "backend.example.test")
        assert page.locator('[name=upstream_verify][type=checkbox]').is_checked()
        screenshot("security-upstream-tls.png")
        save = page.locator("form.resource-editor button[type=submit]")
        dialog = page.locator("#credential-dialog")
        save.click()
        dialog.wait_for(state="visible")
        screenshot("security-confirmation.png")
        dialog.locator('[value=cancel]').click()
        assert page.input_value("#f-domains") == "app.example.test"
        save.click()
        dialog.locator("#credential-password").fill(harness.PASSWORD)
        dialog.locator('[value=accept]').click()
        page.wait_for_url(harness.BASE + "/hosts?saved=1")
        page.goto(harness.BASE + "/streams/new")
        page.fill("#f-name", "Private TCP and UDP service")
        page.fill("#f-incoming_port", "25565")
        page.fill("#f-target", "192.0.2.20")
        page.fill("#f-port", "25565")
        page.fill("#f-auth_domain", "stream.example.test")
        page.locator('[name=udp][type=checkbox]').check()
        assert page.input_value("#f-connection_limit") == "112"
        assert page.input_value("#f-client_connection_limit") == "32"
        page.locator("#f-client_connection_limit").scroll_into_view_if_needed()
        screenshot("security-stream-limits.png")
        page.goto(harness.BASE + "/settings/1")
        page.get_by_role("tab", name="Security", exact=True).click()
        assert page.input_value("#f-remember_days") == "30"
        assert page.input_value("#f-api_token_days") == "7"
        screenshot("security-session-settings.png")
        page.locator("form.resource-editor button[type=submit]").click()
        dialog.wait_for(state="visible")
        assert dialog.locator("#credential-password").input_value() == ""
        dialog.locator('[value=cancel]').click()
        page.set_viewport_size({"width":1280, "height":720})
        harness.check_list_position(page)
        browser.close()
        print("PASS confirmation, upstream trust defaults, stream quota defaults and session settings")


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()
