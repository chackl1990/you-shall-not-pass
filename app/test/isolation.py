"""Verify isolation across a management account and two local lists in Chromium."""
import re
import secrets
import time

import browser as harness
from browser import BASE, PASSWORD, shutil, sync_playwright


def smoke(token):
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.set_default_timeout(12000)

        def encrypted_login(tab, password, denied=False):
            tab.fill("#username", "operator")
            tab.fill("#password", password)
            if not denied:
                tab.click("button[type=submit]")
                return
            # A second failure replaces the document at the same URL. Wait for
            # the submitted form, so an earlier alert cannot satisfy this check.
            with tab.expect_navigation(wait_until="domcontentloaded"):
                tab.click("button[type=submit]")
            tab.get_by_role("alert").wait_for()
            assert "Access denied" in tab.get_by_role("alert").inner_text()
            assert tab.locator("[data-retry-after]").get_attribute("data-retry-after") == "5"
            assert tab.locator("button[type=submit]").is_disabled()
            assert not re.search(r"YouShallNotPass|nginx|angie|ruby|puma|tabler|Department|operator", tab.content(), re.I)

        page.goto(BASE + "/")
        page.fill("#token", token)
        page.fill("#confirm", PASSWORD)
        encrypted_login(page, PASSWORD)
        page.wait_for_url(BASE + "/")
        alpha, beta = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        for name, password in [("Department A", alpha), ("Department B", beta)]:
            page.goto(BASE + "/user_lists/new")
            page.fill("#f-name", name)
            page.get_by_role("button", name="Save changes").click()
            harness.confirm_action(page)
            page.get_by_text("Add member").click()
            page.fill("#f-username", "operator")
            page.fill("#f-password", password)
            page.fill("#f-confirm", password)
            page.get_by_role("button", name="Save changes").click()
            harness.confirm_action(page)
            page.get_by_text("operator", exact=True).last.wait_for()
            page.wait_for_url(re.compile(r".+/user_lists/\d+\?saved=1"))
        page.goto(BASE + "/hosts/new")
        page.fill("#f-name", "Restricted application")
        page.fill("#f-domains", "localhost")
        page.select_option("#f-type", "redirect")
        page.fill("#f-redirect_url", BASE + "/")
        page.get_by_role("tab", name="Login").click()
        page.select_option("#f-login", "gui")
        page.locator("#f-user_list_ids + .choices").get_by_role("checkbox", name="Department B", exact=True).check()
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/hosts?saved=1")
        anonymous = browser.new_context(ignore_https_errors=True)
        visitor = anonymous.new_page()
        visitor.set_default_timeout(12000)
        portal = "https://localhost:18091"
        visitor.goto(portal + "/")
        visitor.wait_for_url(portal + "/_gate/login")
        encrypted_login(visitor, PASSWORD, denied=True)
        encrypted_login(visitor, alpha, denied=True)
        encrypted_login(visitor, beta)
        visitor.wait_for_url(BASE + "/login")
        encrypted_login(visitor, beta, denied=True)
        time.sleep(5.1)  # The failed management login also delays confirmation from this IP.
        assert anonymous.request.get(portal + "/", max_redirects=0).status == 301
        assert anonymous.request.get(BASE + "/", max_redirects=0).status == 303
        assert anonymous.request.get(BASE + "/api/version/check", max_redirects=0).status == 401
        print("PASS one username, three independent passwords, no cross-list or management access")
        page.goto(BASE + "/hosts")
        page.locator("tr[data-edit] .record-id").first.click()
        page.select_option("#f-type", "management")
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/hosts?saved=1")
        session = browser.new_context(ignore_https_errors=True)
        console = session.new_page()
        console.set_default_timeout(10000)
        console.goto(portal + "/")
        console.wait_for_url(portal + "/_access/login")
        encrypted_login(console, beta)
        console.wait_for_url(portal + "/login")
        encrypted_login(console, PASSWORD)
        console.wait_for_url(portal + "/")
        assert session.request.get(portal + "/_gate/gate.js").status == 200
        console.goto(portal + "/_access/account")
        console.get_by_text("Sign out all sessions").click()
        console.wait_for_url(portal + "/_access/login")
        assert session.request.get(portal + "/_gate/gate.js", max_redirects=0).status == 303
        print("PASS separate host and management sessions on the same origin")
        browser.close()


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()

