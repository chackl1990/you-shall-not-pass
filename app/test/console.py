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

        def save(url, routine=False):
            with page.expect_navigation(wait_until="domcontentloaded"):
                page.get_by_role("button", name="Save changes").click()
                if not routine:
                    harness.confirm_action(page)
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
        assert page.locator("main").bounding_box()["width"] <= 1000
        assert page.locator("#restart-dot").is_hidden()

        def with_restart(route):
            response = route.fetch()
            payload = response.json()
            payload["restart_required"] = True
            route.fulfill(response=response, json=payload)

        page.route(BASE + "/monitoring/live", with_restart)
        check("/")
        page.locator('a[href="/updates"] #restart-dot').wait_for()
        page.unroute(BASE + "/monitoring/live", with_restart)
        for path in ["hosts","streams","users","user_lists","lists","certificates"]:
            check("/" + path)
            check("/" + path + "/new")
            assert page.locator("#record-editor:modal").is_visible()
            page.keyboard.press("Escape")
            page.wait_for_url(BASE + "/" + path)
        check("/updates")
        assert page.locator("#update-source option").count() == 4
        assert page.locator("main h2.card-title").all_inner_texts() == [
            "Update Ruby Apps and Scripts", "Update Ruby Gems / Dependencies", "Emergency Patch"]
        buttons = page.locator('main button[value^="restart"]')
        assert buttons.count() == 3
        assert len({buttons.nth(i).bounding_box()["y"] for i in range(3)}) == 1
        assert page.locator("#restart-dot").is_hidden()
        assert page.locator('button[value="check_gems"]').inner_text() == "Check gems"
        for action, label in [("restart_ruby", "Restart Ruby"), ("restart_nginx", "Restart Angie"),
                              ("restart", "Restart Docker"), ("gems", "Update gems")]:
            button = page.locator(f'button[value="{action}"]')
            assert button.is_visible() and button.inner_text() == label
            assert button.get_attribute("data-confirm")
        page.set_viewport_size({"width":360, "height":820})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.set_viewport_size({"width":1280, "height":820})
        assert "Prepare Angie update via APT" in page.locator("main").inner_text()
        page.get_by_text("Emergency steps on the Docker host").click()
        for label in ["RUBY_IMAGE=ruby:", "Prepare Ruby update from Docker Hub", "docker compose pull gate", "docker compose up -d"]:
            assert label in page.locator("main").inner_text()
        assert not page.locator("#patch-sha").count()
        for component in ("Ruby", "Angie"):
            assert page.get_by_role("button", name=f"Check {component} for updates").is_visible()
            assert "Not checked" in page.locator("h3:has([role=status])").filter(has_text=component).inner_text()
        page.select_option("#update-source", "custom")
        assert page.is_visible("#update-tag")
        page.select_option("#update-source", "main")
        assert not page.is_visible("#update-tag")
        assert "docker compose restart gate" in page.locator("main").text_content()
        check("/certificates")
        page.locator("#http-test summary").click()
        assert "Recent tests and results are public" in page.locator("#http-test").inner_text()
        assert page.locator("#http-test [data-test-mode=external]").is_disabled()
        page.fill("#http-domain", "diagnostic.example.test")
        page.click("#http-test [data-test-mode=local]")
        page.locator("#http-test [role=status]").filter(has_text="Local proof matched").wait_for()
        assert page.input_value("#http-domain") == "diagnostic.example.test"
        switch = page.locator("#acme-enabled")
        assert not switch.is_checked()
        for enabled in (True, False):
            with page.expect_navigation():
                switch.click()
            check("/certificates")
            assert switch.is_checked() == enabled
        check("/certificates/new")
        assert page.input_value("#certificate-type") == "acme"
        page.fill("#certificate-domains", "one.example.test, two.example.test, three.example.test")
        page.select_option("#test-domain", "one.example.test")
        page.route("**/certificates/http-test", lambda route: route.fulfill(json={
            "domain":"one.example.test", "outcome":"failed", "message":"Local proof did not match."
        }))
        page.click("#new-cert [data-test-mode=local]")
        page.locator("#new-cert [role=status]").filter(has_text="Local proof did not match").wait_for()
        page.unroute("**/certificates/http-test")
        assert "Failed" in page.locator("#http-domain-results tr").filter(has_text="one.example.test").inner_text()
        page.select_option("#test-domain", "two.example.test")
        page.click("#new-cert [data-test-mode=local]")
        page.locator("#new-cert [role=status]").filter(has_text="two.example.test · Local proof matched").wait_for()
        assert "Passed" in page.locator("#http-domain-results tr").filter(has_text="two.example.test").inner_text()
        assert "Not tested" in page.locator("#http-domain-results tr").filter(has_text="three.example.test").inner_text()
        page.fill("#acme-email", "admin@example.org")
        page.check("#acme-terms")
        warnings = []
        def cancel_warning(dialog):
            warnings.append(dialog.message)
            dialog.dismiss()
        page.once("dialog", cancel_warning)
        page.click("#new-cert button[type=submit]")
        assert len(warnings) == 1 and "one.example.test" in warnings[0] and "two.example.test" not in warnings[0]
        assert "Failed HTTP-01 test" in warnings[0] and "No HTTP-01 test: three.example.test" in warnings[0]
        page.select_option("#test-domain", "one.example.test")
        page.click("#new-cert [data-test-mode=local]")
        page.locator("#new-cert [role=status]").filter(has_text="Local proof matched").wait_for()
        assert "Passed" in page.locator("#http-domain-results tr").filter(has_text="one.example.test").inner_text()

        page.fill("#certificate-domains", "*.site.example.org")
        page.fill("#acme-email", "admin@example.org")
        for provider in ("strato", "hover", "he"):
            page.select_option("#dns-provider", provider)
            assert page.locator(f'[data-provider="{provider}"] [data-password-warning]').is_visible()
        page.select_option("#dns-provider", "cloudflare")
        assert page.locator("[data-password-warning]:visible").count() == 0
        assert not page.locator("#new-cert [data-http-controls]").is_visible()
        page.fill('[data-provider="cloudflare"] [data-credential="api_token"]', "test-only-private")
        page.check("#acme-terms")
        page.click("#new-cert button[type=submit]")
        page.wait_for_url(BASE + "/certificates?saved=1")
        page.get_by_text("Queued", exact=True).wait_for()
        page.get_by_text("Queued", exact=True).click()
        assert page.input_value("#dns-timeout") == "60"
        page.fill("#dns-timeout", "90")
        page.get_by_role("button", name="Save timeout").click()
        page.wait_for_url(re.compile(r".+/certificates/\d+\?saved=1"))
        assert page.input_value("#dns-timeout") == "90"
        check("/certificates")
        page.locator("details summary").filter(has_text="DNS request log").click()
        log = page.locator("#certificate-events").inner_text()
        assert page.locator("pre#certificate-events").evaluate("el => getComputedStyle(el).overflowY === 'scroll'")
        assert "DNS-01" in log and "Request skipped" in log and "test-only-private" not in page.content()
        assert page.input_value("#renewal-divisor") == "4"
        assert page.locator("#renewal-divisor option").all_text_contents() == ["1/2", "1/4", "1/8", "1/16", "1/32"]
        page.select_option("#renewal-divisor", "8")
        page.get_by_role("button", name="Save threshold").click()
        page.wait_for_url(BASE + "/certificates?saved=1")
        assert page.input_value("#renewal-divisor") == "8"
        page.get_by_role("button", name="Check certificates now").click()
        page.wait_for_url(BASE + "/certificates?log=1")
        page.locator("#certificate-events").filter(has_text="Manual certificate check queued.").wait_for()
        page.get_by_role("link", name="Refresh log").click()
        page.get_by_text(re.compile("Manual certificate check · .*threshold 1/8")).wait_for()
        for path in ["config","logs","locks","backups","settings","logs?log=access"]:
            check("/" + path)
        page.uncheck("#log-follow")
        for log in ["access", "saved_access", "audit", "errors", "ruby_management", "ruby_relay", "acme", "ruby_public"]:
            check("/logs?log=" + log)
            assert not page.is_checked("#log-follow")
            assert page.locator("pre#log-text").is_visible()
            assert page.locator("#log-text").evaluate("el => getComputedStyle(el).overflowY === 'scroll'")
            assert token not in page.content()
        assert "Portal ready" in page.locator("#log-text").inner_text()
        page.locator("#log-status").filter(has_text="Updated").wait_for(timeout=9000)
        assert not page.is_checked("#log-follow")
        check("/settings")
        assert page.input_value("#f-log_interval") == "30"
        page.get_by_role("tab", name="Security", exact=True).click()
        blocked = page.get_by_label("Blocked connection handling", exact=True)
        assert blocked.input_value() == "444"
        blocked.select_option("403")
        assert page.get_by_role("heading", name="Filesystem isolation").is_visible()
        for service in ("Ruby-Management", "Angie", "Ruby-Public"):
            row = page.get_by_role("cell", name=service, exact=True).locator("..")
            assert row.locator("td").nth(1).inner_text() in ("Enforced", "Unprotected")
        assert page.input_value("#f-login_delay") == "5"
        page.get_by_role("tab", name="Angie").click()
        assert page.input_value("#f-default_site") == "block"
        assert page.input_value("#f-stream_check_interval") == "3"
        assert page.input_value("#f-geoip_source") == "ipdeny"
        page.get_by_role("tab", name="Network").click()
        page.select_option("#f-geoip_source", "paused")
        page.get_by_role("tab", name="Angie").click()
        page.fill("#f-stream_check_interval", "0,75")
        page.fill("#f-log_interval", "2")
        save("/settings")
        assert page.input_value("#f-blocked_response") == "403"
        assert page.input_value("#f-default_site") == "block"
        assert page.input_value("#f-log_interval") == "2"
        assert page.input_value("#f-geoip_source") == "paused"
        assert page.input_value("#f-stream_check_interval") == "0.75"
        assert context.request.get("http://127.0.0.1:18092/metrics").status == 403
        page.select_option("#f-timezone", "Europe/Berlin")
        save("/settings")
        assert page.input_value("#f-timezone") == "Europe/Berlin"
        assert page.locator("footer #timezone").inner_text() == "Europe/Berlin"
        assert "Private preview" not in page.locator("footer").inner_text()
        assert page.locator("#navigation a[href='/monitoring']").inner_text().strip() == "Monitoring"
        assert not page.locator("a[href='/migration']").count()
        page.locator("button.nav-link").filter(has_text="Network").click()
        explanation = page.locator("#trusted-proxies").inner_text()
        assert "10.0.0.5" in explanation and "management, HTTP hosts and stream sign-in pages" in explanation
        proxies = page.locator("[data-proxies] input")
        proxies.first.fill("192.0.2.10")
        page.locator("[data-add-proxy]").click()
        proxies.last.fill("edge.example.org")
        save("/settings")
        assert proxies.nth(1).input_value() == "edge.example.org"
        page.locator("button.nav-link").filter(has_text="Network").click()
        page.locator("[data-remove-proxy]").first.click()
        save("/settings")
        assert proxies.first.input_value() == "edge.example.org"
        check("/")
        page.locator("#navigation a[href='/monitoring']").click()
        assert page.locator("[data-metrics-url]").inner_text() == "http://127.0.0.1:18092/metrics"
        assert page.is_checked("#metrics-key-required")
        key = page.input_value("#metrics-key")
        assert context.request.get("http://127.0.0.1:18092/metrics", headers={"Authorization": "Bearer " + key}).status == 200
        # Test both browser paths without putting the test secret on the host clipboard.
        page.evaluate("""Object.defineProperty(navigator, 'clipboard', {configurable:true, value:{
          writeText: async value => { window.copied = value === document.querySelector('#metrics-key').value }
        }})""")
        page.click("#copy-metrics-key")
        assert page.evaluate("window.copied")
        page.evaluate("""delete navigator.clipboard;
          Object.defineProperty(navigator, 'clipboard', {value:undefined});
          document.execCommand = () => false""")
        page.click("#copy-metrics-key")
        assert page.locator("#metrics-copy-status").inner_text().startswith("Key selected")
        assert page.locator("#metrics-key").evaluate("el => el.selectionEnd - el.selectionStart === el.value.length")
        page.uncheck("#metrics-key-required")
        page.click("#metrics-key-form button")
        page.locator("#action-dialog [value=accept]").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/monitoring?saved=1")
        assert context.request.get("http://127.0.0.1:18092/metrics").status == 200
        assert key not in page.content()
        check("/lists/new")
        page.fill("#list-editor [name=name]", "Monitoring clients")
        page.fill("#entries", "192.0.2.0/24")
        page.click("#add-entries")
        page.wait_for_selector("#selected-entries button")
        page.locator("#list-editor button[type=submit]").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/lists?saved=1")
        check("/monitoring")
        allow = page.locator("#metrics-allow-form")
        allow.locator("input[type=search]").fill("Monitoring")
        box = allow.get_by_role("checkbox", name="Monitoring clients")
        box.check()
        allow.get_by_role("button").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/monitoring?saved=1")
        assert box.is_checked()
        spoof = {"X-Forwarded-For": "192.0.2.1", "X-Real-IP": "192.0.2.1", "X-Gate-IP": "192.0.2.1"}
        assert context.request.get("http://127.0.0.1:18092/metrics", headers=spoof).status == 403
        box.uncheck()
        with page.expect_navigation():
            allow.get_by_role("button").click()
            harness.confirm_action(page)
        assert not box.is_checked()
        assert context.request.get("http://127.0.0.1:18092/metrics").status == 200
        check("/lists")
        page.locator("tr[data-row] [data-confirm]").click()
        page.locator("#action-dialog [value=accept]").click()
        harness.confirm_action(page)
        page.get_by_text("No records yet").wait_for()
        check("/monitoring")
        page.check("#metrics-key-required")
        page.click("#metrics-key-form button")
        harness.confirm_action(page)
        page.locator("#metrics-key").wait_for()
        assert context.request.get("http://127.0.0.1:18092/metrics").status == 403
        assert page.input_value("#metrics-key") == key
        check("/lists/new")
        assert page.locator("#list-editor [name=type] option").count() == 3
        page.fill("#list-editor [name=name]", "Temporary")
        page.fill("#entries", "10.0.0.0/8\noffice.example.org\n192.0.2.1-192.0.2.8")
        page.click("#add-entries")
        page.wait_for_selector("#selected-entries button")
        page.locator("#list-editor button[type=submit]").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/lists?saved=1")
        page.locator("tr[data-row] [data-confirm]").click()
        assert "Temporary" in page.locator("#action-dialog").inner_text()
        page.locator("#action-dialog [value=cancel]").click()
        page.locator("#action-dialog").wait_for(state="hidden")
        page.locator("tr[data-row] [data-confirm]").click()
        page.locator("#action-dialog [value=accept]").click()
        harness.confirm_action(page)
        page.get_by_text("No records yet").wait_for()
        check("/users/new")
        page.fill("#f-username","manager")
        page.fill("#f-password",PASSWORD)
        page.fill("#f-confirm",PASSWORD)
        save("/users")
        check("/user_lists/")
        check("/user_lists/new")
        assert page.locator("#f-type").count() == 0
        page.fill("#f-name","Staff")
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.get_by_text("Add member").click()
        page.fill("#f-username","gate-user")
        page.fill("#f-password",PASSWORD)
        page.fill("#f-confirm",PASSWORD)
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.get_by_text("gate-user", exact=True).wait_for()
        check("/hosts/")
        for domain in ("test.device.example.org", "*.device.example.org"):
            check("/certificates/new")
            page.select_option("#certificate-type", "self_signed")
            page.fill("#certificate-domains", domain)
            page.click("#new-cert button[type=submit]")
            page.wait_for_url(BASE + "/certificates?saved=1")
        check("/hosts/new")
        page.fill("#f-domains", "test.device.example.org/path")
        for name in ("websockets", "block_exploits", "force_ssl", "http2", "http3"):
            assert page.locator(f"[name={name}]").is_checked(), name
        buffering = page.locator('input[type=checkbox][name=proxy_request_buffering]')
        assert buffering.count() == 1 and buffering.is_visible() and not buffering.is_checked()
        assert page.get_by_role("checkbox", name="Response buffering", exact=True).is_visible()
        for name in ("proxy_redirect", "proxy_buffering", "acme_passthrough"):
            assert not page.locator(f"[name={name}]").is_checked(), name
        page.get_by_role("tab", name="SSL/TLS", exact=True).click()
        page.wait_for_function("""() => document.querySelector('#f-certificate_id option:checked').textContent.includes('*.device.example.org')""", timeout=5000)
        cert = page.locator("#f-certificate_id")
        wildcard = cert.input_value()
        assert wildcard.isdigit()
        exact = cert.select_option(label="test.device.example.org")[0]
        page.get_by_role("tab", name="General").click()
        page.fill("#f-domains", "other.device.example.org")
        page.get_by_role("tab", name="SSL/TLS", exact=True).click()
        assert cert.input_value() == exact
        cert.select_option("auto")
        page.wait_for_function("id => document.querySelector('#f-certificate_id').value === id", arg=wildcard)
        page.uncheck("[name=http3]")
        page.check("[name=acme_passthrough]")
        assert page.locator("#f-acme_port").is_visible()
        assert page.input_value("#f-acme_port") == "80"
        assert "Both ports match" in page.locator("#acme-routing").inner_text()
        page.get_by_role("tab", name="General").click()
        page.select_option("#f-scheme", "https")
        page.fill("#f-port", "5001")
        page.get_by_role("tab", name="SSL/TLS", exact=True).click()
        assert "Application → HTTPS port 5001" in page.locator("#acme-routing").inner_text()
        assert page.input_value("#f-acme_port") == "80"
        page.uncheck("[name=acme_passthrough]")
        page.get_by_role("tab", name="Advanced").click()
        assert page.locator(".proxy-tuning input:checked").count() == 6
        limit = page.locator(".proxy-tuning:has(#f-client_body_buffer_size) + .proxy-tuning #f-client_max_body_size")
        assert limit.input_value() == "100m"
        body_switch = page.locator('input[name="tuning[client_max_body_size][enabled]"]')
        body_switch.uncheck()
        assert not limit.is_editable()
        body_switch.check()
        limit.fill("125m")
        assert page.input_value("#f-client_body_buffer_size") == "128k"
        assert buffering.is_hidden()
        page.get_by_role("button", name="Upload · 256 KiB").click()
        assert page.input_value("#f-client_body_buffer_size") == "256k"
        assert buffering.is_checked()
        page.get_by_role("button", name="Streaming", exact=True).click()
        assert not buffering.is_checked()
        page.get_by_role("button", name="Standard · 128 KiB").click()
        assert buffering.is_checked()
        assert page.input_value("#f-client_body_buffer_size") == "128k"
        assert page.input_value("#f-proxy_read_timeout") == "3600s"
        page.get_by_role("tab", name="General").click()
        assert buffering.is_visible() and buffering.is_checked()
        assert not page.locator("[name=proxy_buffering]").is_checked()
        port = page.locator("#f-port").bounding_box()
        toggle = page.locator("[name=websockets]").bounding_box()
        assert toggle["y"] >= port["y"] + port["height"]
        assert page.locator("#record-editor:modal").bounding_box()["width"] <= 660
        page.get_by_role("tab", name="Managers").click()
        selection = page.locator("#f-manager_ids + .choices")
        selection.get_by_role("searchbox").fill("MANAG")
        selection.get_by_role("checkbox", name="manager", exact=True).check()
        selection.get_by_role("searchbox").fill("not found")
        assert "No matches" in selection.inner_text()
        selection.get_by_role("searchbox").fill("")
        assert selection.get_by_role("checkbox", name="manager", exact=True).is_checked()
        page.get_by_role("tab", name="General").click()
        page.fill("#f-name","Private service")
        assert page.locator("label[for=f-target]").inner_text() == "Destination"
        page.fill("#f-domains","localhost")
        page.click("[data-add-domain]")
        page.locator("[data-domains] input").last.fill("second.example.org")
        page.click("[data-add-domain]")
        page.locator("[data-remove-domain]").last.click()
        page.select_option("#f-type","redirect")
        assert buffering.is_hidden()
        assert page.locator("#f-upstream_http_version").is_hidden()
        page.fill("#f-redirect_url","https://127.0.0.1:18444")
        page.get_by_role("tab", name="Login").click()
        page.select_option("#f-login","gui")
        full_bypass = page.locator("#f-bypass_ids + .choices")
        otp_bypass = page.locator("#f-otp_bypass_ids + .choices")
        assert full_bypass.is_visible() and otp_bypass.is_visible()
        assert full_bypass.bounding_box()["y"] < otp_bypass.bounding_box()["y"]
        page.locator("#f-user_list_ids + .choices").get_by_role("checkbox", name="Staff", exact=True).check()
        save("/hosts")
        row = page.locator("tr[data-edit]").filter(has_text="Private service")
        assert row.locator("td").first.inner_text() == row.get_attribute("data-edit").split("/")[-1]
        assert row.locator("td").nth(1).inner_text() == "Private service"
        assert page.locator("table thead th").all_text_contents() == [
            "ID", "Name", "Status", "Domains / Sources", "Host type", "Authentication", "Delete"
        ]
        assert row.locator("button").all_inner_texts() == ["Delete"]
        site = row.get_by_role("link", name="Private service", exact=True)
        assert site.get_attribute("href") == "https://localhost:18091"
        with context.expect_page() as opened:
            site.click()
        visitor = opened.value
        visitor.wait_for_url("https://localhost:18091/_gate/login")
        assert visitor.evaluate("window.opener === null && document.referrer === ''")
        visitor.close()
        assert page.url == BASE + "/hosts?saved=1"
        assert row.locator("td").all_inner_texts()[3:6] == ["localhost\nsecond.example.org", "Redirection", "GUI login"]
        page.locator("[data-filter]").fill("second.example.org")
        assert row.is_visible()
        row.locator("td").nth(2).click()
        page.locator("#f-name").wait_for()
        assert page.locator("#record-editor").get_by_text("Domains / Sources", exact=True).is_visible()
        assert page.input_value("#f-client_max_body_size") == "125m"
        assert not page.locator("[name=http3]").is_checked()
        editor_top = page.locator("#record-editor").bounding_box()["y"]
        assert page.locator("[data-domains] input").nth(1).input_value() == "second.example.org"
        assert page.input_value("#f-certificate_id") == ""
        page.get_by_role("tab", name="Sign-in protection").click()
        page.locator("#panel-protection [name=rule]").wait_for()
        assert not page.locator("#f-name").is_visible()
        editor_after = page.locator("#record-editor").bounding_box()["y"]
        assert abs(editor_after - editor_top) < 1, (editor_top, editor_after)
        page.fill("#panel-protection [name=rule]", "192.0.2.1")
        page.get_by_role("button", name="Add rule").click()
        page.keyboard.press("Escape")
        page.locator("#action-dialog").wait_for(state="hidden")
        page.get_by_role("tab", name="General").click()
        page.fill("#f-name","Renamed")
        save("/hosts", routine=True)
        page.get_by_role("link", name=re.compile("^Edit host ID ")).first.press("Enter")
        revision = page.locator(".revision-row").first
        revision.wait_for()
        assert revision.bounding_box()["height"] <= 36
        revision.locator("summary").click()
        assert revision.get_by_role("button", name="Restore version").is_visible()
        revision.locator("summary").click()
        page.get_by_role("tab", name="Access", exact=True).click()
        page.get_by_role("link", name="View logs").click()
        page.wait_for_url(re.compile(r".+/logs\?log=access&scope=hosts:\d+"))
        assert page.locator("[name=scope]").input_value().startswith("hosts:")
        assert page.locator("pre#log-text").is_visible()
        assert not page.is_checked("#log-follow")
        scope = page.locator("#log-filters select[name=scope]")
        host_scope = scope.input_value()
        page.fill("#log-filters input[name=ip]", "192.0.2.1")
        scope.select_option("")
        page.wait_for_url("**/logs?log=access&scope=&ip=192.0.2.1")
        assert scope.input_value() == "" and not page.is_checked("#log-follow")
        page.get_by_role("link", name="Sign-ins").click()
        assert page.locator("table").is_visible() and not page.locator("#log-text").count()
        page.select_option("#log-filters select[name=result]", "failed")
        scope.select_option(host_scope)
        page.wait_for_url("**/logs?log=login_logs&scope=hosts%3A*&ip=&result=failed")
        assert scope.input_value() == host_scope
        page.get_by_role("link", name="Changes", exact=True).click()
        scope.select_option("")
        page.wait_for_url("**/logs?log=audit&scope=")
        assert page.locator("pre#log-text").is_visible()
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
        assert not re.search(r"nginx|angie|tabler|ruby|puma|YouShallNotPass|mark[.]svg|icon[.]svg",page.content(),re.I)
        page.fill("#username","gate-user")
        page.fill("#password",PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(re.compile(r"https://127[.]0[.]0[.]1:18444/.*"))
        check("/lists/new")
        page.fill("#list-editor [name=name]","Local IP")
        page.fill("#entries","127.0.0.1")
        page.click("#add-entries")
        page.wait_for_selector("#selected-entries button")
        page.locator("#list-editor button[type=submit]").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/lists?saved=1")
        check("/hosts")
        page.locator("tr[data-edit] .record-id").first.click()
        page.get_by_role("tab", name="Access").click()
        page.locator("#f-deny_ids + .choices").get_by_role("checkbox", name="Local IP", exact=True).check()
        save("/hosts")
        assert page.goto(portal + "/").status == 403
        # Upstream transport is independent of browser-facing HTTP/3.
        check("/hosts/new")
        page.fill("#f-name", "QUIC test")
        page.fill("#f-domains", "quic.example.org")
        page.fill("#f-target", "127.0.0.1")
        page.fill("#f-port", "443")
        version = page.get_by_label("Upstream HTTP version", exact=True)
        upgrade = page.locator("[name=websockets]")
        assert version.input_value() == "1.1" and upgrade.is_checked()
        clients = [page.locator("[name=http2]"), page.locator("[name=http3]")]
        assert version.is_disabled()
        assert all(client.is_checked() and client.is_enabled() for client in clients)
        page.select_option("#f-scheme", "https")
        version.select_option(label="HTTP/2")
        assert upgrade.is_enabled() and upgrade.is_checked()
        assert version.evaluate("el => el.checkValidity()")
        version.select_option("1.1")
        assert upgrade.is_enabled() and upgrade.is_checked()
        version.select_option(label="HTTP/3 (QUIC)")
        assert upgrade.is_enabled() and upgrade.is_checked()
        page.select_option("#f-scheme", "http")
        assert version.is_disabled() and version.input_value() == "1.1"
        assert all(client.is_checked() and client.is_enabled() for client in clients)
        page.select_option("#f-scheme", "https")
        version.select_option("3")
        page.get_by_role("tab", name="SSL/TLS", exact=True).click()
        page.select_option("#f-certificate_id", "")
        page.uncheck("[name=force_ssl]")
        assert all(not client.is_checked() and client.is_disabled() for client in clients)
        assert version.is_disabled() and version.input_value() == "1.1"
        page.check("[name=force_ssl]")
        assert all(client.is_checked() and client.is_enabled() for client in clients)
        page.uncheck("[name=http2]")
        assert not page.is_checked("[name=http3]")
        page.check("[name=http3]")
        assert page.is_checked("[name=http2]")
        page.uncheck("[name=http3]")
        page.get_by_role("tab", name="General", exact=True).click()
        version.select_option("3")
        save("/hosts")
        page.locator("tr[data-edit]").filter(has_text="QUIC test").locator(".record-id").click()
        assert version.input_value() == "3" and page.input_value("#f-scheme") == "https"
        assert upgrade.is_enabled() and upgrade.is_checked()
        assert page.is_checked("[name=http2]") and not page.is_checked("[name=http3]")
        # Save directly from General, without waiting for a TLS preview.
        check("/hosts/new")
        page.fill("#f-name", "Wildcard match")
        page.select_option("#f-type", "dead")
        page.fill("#f-domains", "test.device.example.org")
        save("/hosts")
        page.locator("tr[data-edit]").filter(has_text="Wildcard match").locator(".record-id").click()
        assert page.input_value("#f-certificate_id") == wildcard
        for name in ("alpha 10", "Alpha 2"):
            check("/hosts/new")
            page.fill("#f-name", name)
            page.select_option("#f-type", "dead")
            page.fill("#f-domains", name.split()[1] + ".sort.example.org")
            save("/hosts")
        names = page.locator("tr[data-edit] td:nth-child(2) strong")
        assert names.all_inner_texts()[:2] == ["Alpha 2", "alpha 10"]
        page.fill("[data-filter]", "alpha")
        page.click('button[title="Sort by Name"]')
        assert names.all_inner_texts()[-2:] == ["alpha 10", "Alpha 2"]
        assert page.locator("th[aria-sort=descending]").inner_text().lower() == "name"
        assert page.locator("tr[data-edit]:visible").count() == 2
        page.locator('button[title="Sort by ID"]').press("Enter")
        ids = list(map(int, page.locator("tr[data-edit] td.record-id").all_text_contents()))
        assert ids == sorted(ids)
        page.locator("tr[data-edit]:visible").last.locator("td").nth(2).click()
        assert page.input_value("#f-name") == "Alpha 2"
        check("/hosts/new")
        page.fill("#f-name", "Availability test")
        page.fill("#f-domains", "maintenance.example.org")
        page.fill("#f-target", "127.0.0.1")
        page.fill("#f-port", "6543")
        page.get_by_role("tab", name="SSL/TLS", exact=True).click()
        page.select_option("#f-certificate_id", "")
        page.uncheck("[name=force_ssl]")
        page.get_by_role("tab", name="Availability", exact=True).click()
        assert page.input_value("#f-offline_action") == "neutral"
        assert not page.locator("#f-offline_target").is_visible()
        page.select_option("#f-offline_action", "target")
        assert page.locator("#f-offline_target").is_visible()
        page.fill("#f-offline_target", "127.0.0.1")
        page.fill("#f-offline_port", "6544")
        page.select_option("#f-offline_action", "neutral")
        page.check('input[type="checkbox"][name="maintenance_enabled"]')
        page.select_option("#f-maintenance_action", "html")
        page.fill("#f-maintenance_html", "<h1>Scheduled maintenance</h1>")
        save("/hosts")
        page.fill("[data-filter]", "")
        row = page.locator("tr[data-edit]").filter(has_text="Availability test")
        assert row.get_by_text("Maintenance", exact=True).is_visible()
        response = context.request.get("http://127.0.0.1:18090/", headers={"Host": "maintenance.example.org"})
        assert response.status == 503 and response.text() == "<h1>Scheduled maintenance</h1>"
        row.locator(".record-id").click()
        page.get_by_role("tab", name="Availability", exact=True).click()
        assert page.is_checked('input[type="checkbox"][name="maintenance_enabled"]')
        assert page.input_value("#f-maintenance_html") == "<h1>Scheduled maintenance</h1>"
        page.uncheck('input[type="checkbox"][name="maintenance_enabled"]')
        save("/hosts")
        row = page.locator("tr[data-edit]").filter(has_text="Availability test")
        assert not row.get_by_text("Maintenance", exact=True).count()
        browser.close()
        print("PASS console, host creation, upstream HTTP versions, availability, sorting, wildcard selection, revision, protected redirect, network denial")


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()
