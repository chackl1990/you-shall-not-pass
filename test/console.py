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
        page.fill("#token", token)
        page.fill("#username", "gate-admin")
        page.fill("#password", PASSWORD)
        page.fill("#confirm", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")
        for path in ["hosts","streams","users","user_lists","lists","certificates"]:
            check("/" + path)
            check("/" + path + "/new")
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
        portal = "https://localhost:18091"
        assert context.request.get(portal + "/", max_redirects=0).status == 303
        page.goto(portal + "/")
        page.wait_for_url(portal + "/_gate/login")
        assert "Private service" not in page.content() and "Renamed" not in page.content()
        assert not re.search(r"nginx|tabler|ruby|puma",page.content(),re.I)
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
        assert context.request.get(portal + "/",max_redirects=0).status == 403
        print("PASS console, user and host creation, revision, protected redirect, network denial")
        browser.close()


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()
