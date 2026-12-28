"""Synthetic import, certificate assignment and management-only downloads."""
import io
import os
import sqlite3
import tempfile
import zipfile
from pathlib import Path

import browser as harness
from browser import BASE, PASSWORD, shutil, sync_playwright


def smoke(token):
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.set_default_timeout(10000)
        page.goto(BASE + "/")
        page.fill("#token", token)
        page.fill("#username", "operator")
        page.fill("#password", PASSWORD)
        page.fill("#confirm", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")
        page.goto(BASE + "/migration")
        page.get_by_text("Check source and preview").click()
        harness.confirm_action(page)
        page.get_by_text("Name mismatch", exact=True).wait_for()
        assert "test-hidden-token" not in page.content()
        page.get_by_text("Import disabled services").click()
        page.click("#action-dialog [value=accept]")
        harness.confirm_action(page)
        page.get_by_text("Import review", exact=True).wait_for()
        page.get_by_text("Prepare certificate").click()
        assert page.input_value("#certificate-type") == "acme"
        assert page.input_value("#dns-provider") == "cloudflare"
        assert page.input_value("#certificate-domains") == "*.example.test"
        assert page.locator('#dns-provider option').count() >= 91
        page.select_option('#dns-provider', 'route53')
        assert page.locator('[data-provider=route53] [data-credential=exclusive]').is_visible()
        assert page.locator('[data-provider=cloudflare] [data-credential=api_token]').is_disabled()
        page.select_option('#dns-provider', 'dnsmulti')
        assert page.locator('[data-provider=dnsmulti] [data-credential=routes_json]').is_enabled()
        page.select_option('#dns-provider', 'cloudflare')
        assert page.locator('[data-provider=dnsmulti] [data-credential=routes_json]').is_disabled()
        zone = page.locator('#cloudflare-zone')
        assert zone.input_value() == "" and not zone.is_visible()
        assert not zone.evaluate('field => field.required')
        assert not page.locator('input[name=staging]').is_checked()
        page.fill('#acme-email', 'example@example.test')
        page.fill('[data-provider=cloudflare] [data-credential=api_token]', 'test-token')
        page.check('#acme-terms')
        page.route('**/_gate/challenge', lambda r: r.fulfill(status=421, body='Request failed'))
        page.get_by_role("button", name="Add certificate").click()
        page.get_by_text('HTTP 421', exact=False).wait_for()
        assert 'X25519' not in page.content()
        page.unroute('**/_gate/challenge')
        page.select_option("#certificate-type", "self_signed")
        page.get_by_role("button", name="Add certificate").click()
        page.wait_for_url(BASE + "/certificates?saved=1")
        page.locator("tr[data-edit] .record-id").first.click()
        # Inspect the actual HTTPS attachment in memory, without writing a
        # test private key to the browser's download directory.
        archives = []

        def capture(route):
            response = route.fetch(max_redirects=0)
            assert response.status == 200 and response.headers["content-type"] == "application/zip"
            assert "attachment" in response.headers["content-disposition"]
            with zipfile.ZipFile(io.BytesIO(response.body())) as archive:
                archives.append(archive.namelist())
            route.fulfill(status=204, body="")

        page.route("**/download", capture)
        with page.expect_response("**/download"):
            page.get_by_text("Download public chain").click()
        assert "fullchain.pem" in archives[0] and "privkey.pem" not in archives[0]
        page.get_by_text("Export with private key").click()
        page.fill('input[data-key=password]', PASSWORD)
        with page.expect_response("**/download"):
            page.get_by_role("button", name="Export certificate and key").click()
            page.click("#action-dialog [value=accept]")
        assert "privkey.pem" in archives[1]
        page.goto(BASE + "/migration")
        page.locator('a[href^="/migration?report="]').first.click()
        page.select_option("select[name=certificate]", index=1)
        page.get_by_role("button", name="Assign", exact=True).click()
        page.click("#action-dialog [value=accept]")
        harness.confirm_action(page)
        page.get_by_text("Assigned a matching certificate to 1 disabled services", exact=False).wait_for()
        assert page.locator("tr[data-row]").filter(has_text="Needs review").count() == 1
        page.get_by_text("Apply source default site").click()
        page.click("#action-dialog [value=accept]")
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/migration?saved=1")
        page.goto(BASE + "/settings")
        assert page.input_value("#f-default_site") == "444"
        page.goto(BASE + "/hosts")
        host = page.locator("tr[data-edit]").filter(has_text="deep.app.example.test")
        host.locator(".record-id").click()
        page.check("input[name=review_import]")
        page.check("input[name=enabled]")
        page.get_by_role("tab", name="Access", exact=True).click()
        page.check("input[name=cloudflare_only]")
        page.get_by_role("tab", name="SSL/TLS", exact=True).click()
        assert page.input_value("#f-certificate_id") == ""
        # *.example.test does not cover deep.app.example.test. The explicit
        # Cloudflare-only host must retain the administrator's origin certificate.
        chosen = page.select_option("#f-certificate_id", index=1)[0]
        assert chosen
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/hosts?saved=1")
        assert host.locator("td").nth(2).inner_text() == "Active"
        host.locator(".record-id").click()
        assert page.locator("input[name=review_import]").count() == 0
        assert page.is_checked("input[name=cloudflare_only]")
        assert page.input_value("#f-certificate_id") == chosen
        print("PASS import preview, DNS plans, certificate downloads, scoped TLS assignment, default site and Cloudflare-only activation")
        browser.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "database.sqlite"
        os.environ["NPM_DIR"] = root
        db = sqlite3.connect(path)
        db.executescript("""
        CREATE TABLE proxy_host (id INTEGER,domain_names TEXT,forward_host TEXT,forward_port INTEGER,enabled INTEGER,certificate_id INTEGER);
        INSERT INTO proxy_host VALUES (5,'["app.example.test"]','127.0.0.1',99,1,6),(6,'["deep.app.example.test"]','127.0.0.1',100,1,6);
        CREATE TABLE certificate (id INTEGER,provider TEXT,domain_names TEXT,meta TEXT);
        INSERT INTO certificate VALUES (6,'letsencrypt','["*.example.test"]','{"dns_provider":"cloudflare","dns_provider_credentials":"test-hidden-token"}');
        CREATE TABLE setting (id TEXT,value TEXT);
        INSERT INTO setting VALUES ('default-site','444');
        """)
        db.close()
        original = path.read_bytes()
        harness.smoke = smoke
        harness.run()
        assert original == path.read_bytes()
