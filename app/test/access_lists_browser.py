"""Access list editor, using the disposable management console."""
import os
from pathlib import Path
import shutil
import browser as harness
from playwright.sync_api import sync_playwright


def smoke(token):
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page(ignore_https_errors=True, viewport={"width":1440, "height":1100})
        page.set_default_timeout(10000)
        page.goto(harness.BASE + "/")
        for field, value in [("token", token), ("username", "administrator"), ("password", harness.PASSWORD), ("confirm", harness.PASSWORD)]:
            page.fill("#" + field, value)
        page.click("button[type=submit]")
        page.wait_for_url(harness.BASE + "/")

        def shot(name):
            if os.getenv("YSNP_LIST_SCREENSHOTS"):
                page.mouse.move(4,4)
                page.screenshot(path=str(Path(os.environ["YSNP_LIST_SCREENSHOTS"]) / name))

        def save():
            page.click("#list-editor button[type=submit]")
            harness.confirm_action(page)
            page.wait_for_url(harness.BASE + "/lists?saved=1")

        page.goto(harness.BASE + "/lists/new")
        page.fill("#list-editor [name=name]", "Office networks")
        page.fill("#entries", "192.0.2.0/99")
        page.click("#add-entries")
        page.get_by_text("Invalid address", exact=False).wait_for()
        assert not page.input_value("#list-values")
        page.fill("#entries", "192.0.2.0/24, 2001:db8::/32\n192.0.2.0/24\n198.51.100.10-198.51.100.25")
        page.click("#add-entries")
        page.wait_for_selector("#selected-entries button")
        assert page.inner_text("#entry-count") == "3"
        shot("access-addresses.png")
        page.select_option("#list-editor [name=type]", "country")
        assert not page.input_value("#list-values")
        total = page.locator("#country-options button").count()
        assert total > 200
        page.click("#country-all")
        assert len(page.input_value("#list-values").split()) == total
        page.click("#country-invert")
        assert not page.input_value("#list-values")
        page.click("#country-invert")
        page.click("#country-none")
        assert not page.input_value("#list-values")
        for term, label in [("Österreich", "Austria · AT"), ("CH", "Switzerland · CH"), ("Germany", "Germany · DE")]:
            page.fill("#country-search", term)
            page.get_by_role("button", name="Add "+label, exact=True).click()
        page.fill("#country-search", "United")
        page.fill("#list-editor [name=name]", "Regional access")
        before = set(page.input_value("#list-values").split())
        page.get_by_role("button", name="Add United States · US").click()
        shot("access-countries.png")
        page.click("#country-invert")
        assert set(page.input_value("#list-values").split()) == before | {"GB","AE"}
        page.click("#country-all")
        assert set(page.input_value("#list-values").split()) == before | {"GB","AE","US"}
        page.click("#country-none")
        assert set(page.input_value("#list-values").split()) == before
        page.fill("#country-search", "no such country")
        for action in ("all","none","invert"):
            assert page.is_disabled("#country-"+action)
        page.fill("#country-search", "")
        page.select_option("#list-editor [name=type]", "addresses")
        assert page.inner_text("#entry-count") == "3"
        page.select_option("#list-editor [name=type]", "country")
        assert page.input_value("#list-values") == "AT\nCH\nDE"
        save()
        row = page.locator("tr[data-row]").filter(has_text="Regional access")
        row.locator("a").first.click()
        page.fill("#country-search", "Switzerland")
        page.get_by_role("button", name="Remove Switzerland · CH").click()
        save()
        row.locator("a").first.click()
        assert page.input_value("#list-values") == "AT\nDE"
        browser.close()
        print("PASS address validation, batch entry, type switching, country search, save and removal")


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()
