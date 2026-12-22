"""Management and protected host smoke test. Same prerequisites as browser.py."""
import re
import browser as harness
from browser import BASE, PASSWORD, shutil, sync_playwright
import os


def smoke(token):
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        context = browser.new_context(ignore_https_errors=True, timezone_id="Europe/Vienna")
        page = context.new_page()
        page.set_default_timeout(5000)
        page.on("pageerror", lambda exc: print("Page error", str(exc)[:160]))

        def check(url):
            response = page.goto(BASE + url)
            assert response.status == 200, (url, response.status, page.locator("body").inner_text()[:250])

        def save(url):
            page.get_by_role("button", name="Save changes").click()
            page.wait_for_load_state("domcontentloaded")
            if page.url != BASE + url + "?saved=1":
                page.wait_for_timeout(800)
            assert page.url == BASE + url + "?saved=1", (page.url, page.locator("body").inner_text()[-400:])

        page.goto(BASE + "/")
        assert "YouShallNotPass" not in page.content()
        assert not page.locator('link[rel="icon"]').count()
        page.fill("#token", token)
        page.fill("#username", "gate-admin")
        page.fill("#password", PASSWORD)
        page.fill("#confirm", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")
        assert "YouShallNotPass" in page.title()
        brand = page.get_by_role("link", name="YouShallNotPass", exact=True)
        brand.wait_for()
        assert brand.locator("img").evaluate("img => img.complete && img.naturalWidth > 0")
        for width in (360, 1024, 1280):
            page.set_viewport_size({"width":width, "height":820})
            assert brand.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        for path in ["hosts","streams","users","user_lists","lists","certificates"]:
            check("/" + path)
            check("/" + path + "/new")
        check("/certificates")
        switch = page.locator("#acme-enabled")
        assert not switch.is_checked()
        for enabled in (True, False):
            with page.expect_navigation():
                switch.click()
            check("/certificates")
            assert switch.is_checked() == enabled
        check("/certificates/new")
        page.select_option("#certificate-type", "acme")
        page.fill("#certificate-domains", "*.site.example.org")
        page.fill("#acme-email", "admin@example.org")
        page.select_option("#dns-provider", "cloudflare")
        page.fill('[data-provider="cloudflare"] [data-credential="api_token"]', "test-only-private")
        page.check("#acme-terms")
        page.click("#new-cert button[type=submit]")
        page.wait_for_url(BASE + "/certificates?saved=1")
        page.get_by_text("Queued", exact=True).wait_for()
        page.locator("details summary").filter(has_text="DNS request log").click()
        log = page.locator("#certificate-events").inner_text()
        assert "DNS-01" in log and "Request skipped" in log and "test-only-private" not in page.content()
        for path in ["config","logs","locks","migration","settings","logs?log=access"]:
            check("/" + path)
        check("/users/new")
        page.fill("#f-username","manager")
        page.fill("#f-password",PASSWORD)
        page.fill("#f-confirm",PASSWORD)
        save("/users")
        check("/user_lists/new")
        page.fill("#f-name","Staff")
        page.get_by_role("button", name="Save changes").click()
        page.get_by_text("Add member").click()
        page.fill("#f-username","gate-user")
        page.fill("#f-password",PASSWORD)
        page.fill("#f-confirm",PASSWORD)
        page.get_by_role("button", name="Save changes").click()
        page.get_by_text("gate-user", exact=True).wait_for()
        check("/hosts/new")
        page.fill("#f-name","Private service")
        page.fill("#f-domains","localhost")
        page.select_option("#f-type","redirect")
        page.fill("#f-redirect_url","https://127.0.0.1:18444")
        page.get_by_role("tab", name="Login").click()
        page.select_option("#f-login","gui")
        page.select_option("#f-user_list_ids",label="Staff")
        save("/hosts")
        page.get_by_text("Edit", exact=True).first.click()
        page.locator("#f-name").wait_for()
        page.fill("#f-name","Renamed")
        save("/hosts")
        page.get_by_text("Edit", exact=True).first.click()
        page.get_by_text("Previous version",exact=False).first.wait_for()
        check("/")
        if os.getenv("SCREENSHOTS"):
            page.screenshot(path="../overview.png")
            page.click("#theme")
            page.screenshot(path="../overview-dark.png")
            page.set_viewport_size({"width":375,"height":812})
            page.get_by_label("Toggle navigation").click()
            page.locator("#navigation.show").wait_for()
            page.screenshot(path="../overview-mobile.png")
            page.set_viewport_size({"width":1280,"height":820})
            page.click("#theme")
        portal = "https://localhost:18091"
        with page.expect_response(portal + "/") as redirect:
            page.goto(portal + "/")
        assert redirect.value.status == 303
        page.wait_for_url(portal + "/_gate/login")
        assert "Private service" not in page.content() and "Renamed" not in page.content()
        assert not re.search(r"nginx|tabler|ruby|puma|YouShallNotPass|mark[.]svg|icon[.]svg",page.content(),re.I)
        page.fill("#username","gate-user")
        page.fill("#password",PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(re.compile(r"https://127[.]0[.]0[.]1:18444/.*"))
        check("/lists/new")
        page.fill("#list-editor [name=name]","Local IP")
        page.fill("#entries","127.0.0.1")
        page.locator("#list-editor button[type=submit]").click()
        page.wait_for_url(BASE + "/lists?saved=1")
        check("/hosts")
        page.get_by_text("Edit",exact=True).first.click()
        page.get_by_role("tab", name="Access").click()
        page.select_option("#f-deny_ids",label="Local IP")
        save("/hosts")
        assert page.goto(portal + "/").status == 403
        print("PASS console, user and host creation, revision, protected redirect, network denial")
        browser.close()


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()
