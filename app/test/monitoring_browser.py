"""Authenticated live monitor smoke test. Run python test/monitoring_browser.py
from the app directory using the same isolated environment as test/browser.py.
"""
import shutil
import time

from playwright.sync_api import sync_playwright

import browser as harness
from browser import BASE, PASSWORD


def smoke(token):
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        context = browser.new_context(ignore_https_errors=True, timezone_id="Europe/Vienna", locale="en-GB")
        page = context.new_page()
        page.set_default_timeout(16000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(type(exc).__name__))
        live = BASE + "/monitoring/live"
        assert context.request.get(live, max_redirects=0).status == 403
        page.goto(BASE + "/")
        page.fill("#token", token)
        page.fill("#username", "dashboard-test")
        page.fill("#password", PASSWORD)
        page.fill("#confirm", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")

        panel = page.locator("#monitoring")
        page.locator("#angie-native").wait_for()
        page.locator('#monitoring[data-state=live]').wait_for()
        assert panel.locator("[data-relay]").is_hidden()
        assert panel.locator("a[href='/monitoring']").count() == 1
        assert panel.locator("#monitor-nginx").get_attribute("data-up") == "true"
        assert panel.locator('[data-metric="latency"]').text_content() == "—"
        assert page.locator('#usage-heading').is_visible()
        assert panel.locator('[data-host-scope="default"]').is_visible()

        # Exercise the manager's actual dashboard and JSON authorization.
        page.goto(BASE + "/users/new")
        page.fill("#f-username", "limited")
        page.fill("#f-password", PASSWORD)
        page.fill("#f-confirm", PASSWORD)
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/users?saved=1")
        page.goto(BASE + "/hosts/new")
        page.fill("#f-name", "Local service")
        page.fill("#f-domains", "monitor.example.test")
        page.fill("#f-target", "127.0.0.1")
        page.fill("#f-port", "8080")
        page.get_by_role("tab", name="Managers").click()
        page.locator("#f-manager_ids + .choices").get_by_role("checkbox", name="limited", exact=True).check()
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/hosts?saved=1")
        limited = browser.new_context(ignore_https_errors=True)
        other = limited.new_page()
        other.set_default_timeout(7000)
        other.goto(BASE + "/")
        other.fill("#username", "limited")
        other.fill("#password", PASSWORD)
        other.click("button[type=submit]")
        other.locator('#monitoring[data-state=live]').wait_for()
        assert not other.locator("#monitor-nginx, .monitor-setup, [data-metric=tls-rejected]").count()
        assert "tls_handshakes_rejected" not in limited.request.get(live).json()
        assert "countries" not in limited.request.get(live).json()
        assert not other.locator("#country-events, .resource-chart").count()
        assert "angie" not in limited.request.get(live).json()
        assert other.locator("#angie-native").count() == 0
        assert "nginx" not in limited.request.get(live).json()
        assert not other.locator('[data-host-scope="default"]').count()
        assert "default" not in limited.request.get(live).json()["hosts"]
        for kind in ("default", "tls_rejected"):
            for view in ("lines", "history"):
                assert limited.request.get(BASE + f"/logs?log={kind}&format={view}").status == 403
        limited.close()

        # Only the following browser requests are simulated, to cover idle,
        # stale and unavailable samples without stopping the actual Angie.
        samples = []
        pending = []
        mode = "live"

        def reply(route):
            samples.append(time.monotonic())
            assert route.request.method == "GET"
            if mode == "slow":
                pending.append(route)
                return
            if mode == "error":
                route.fulfill(status=503, body="Unavailable")
                return
            event = {
                "at": int(time.time()) - (120 if mode == "old" else 0),
                "nginx": {"up": True, "active": 15, "reading": 2, "writing": 4, "waiting": 9},
                "protocols": {name: {"active": 2, "opened_total": 3, "rejected_total": 1,
                                     "upstream_bytes_total": 10240 * len(samples),
                                     "downstream_bytes_total": 20480 * len(samples)} for name in ("tcp","udp")},
                "system": {"nginx_cpu_percent": 0.07, "ruby_management_cpu_percent": 1.2, "ruby_public_cpu_percent": 0,
                           "ruby_relay_cpu_percent": 0.01, "ruby_relay_rss_bytes": 10 * 1024**2,
                           "container_cpu_percent": 0.55, "container_memory_bytes": 200 * 1024**2,
                           "nginx_rss_bytes": (20 + len(samples)) * 1024**2,
                           "ruby_management_rss_bytes": 75 * 1024**2, "ruby_public_rss_bytes": 15 * 1024**2},
                "traffic": {
                    "window_seconds": 10, "requests_per_second": 2.5 * len(samples),
                    "received_per_second": 2097152, "bytes_per_second": 4096, "client_errors": 1, "server_errors": 2, "average_ms": 24.5
                },
                "countries": {code: {"tls_rejected": 0, "unassigned_http": count, "host_4xx": 0, "host_5xx": 0}
                              for count, code in enumerate(("CH", "DE", "AT"), 1)},
                "angie": {"request_mean": 24.5, "upstream_mean": 12.5,
                          "websocket_connection_count": 2, "websocket_connection_mean": 3600000,
                          "websocket_handshake_count": 2, "websocket_handshake_mean": 15,
                          "stream_connection_count": 1, "stream_connection_mean": 60000,
                          "stream_header_count": 1, "stream_header_mean": 7},
                "extra": "should-not-appear"
            }
            if mode == "down":
                event.update(traffic=None, nginx={"up": False})
            route.fulfill(json=event)

        page.route(live, reply)
        page.goto(BASE + "/")
        page.locator('#monitoring[data-state=live]').wait_for()
        page.locator('#monitor-trend[d*="L"]').wait_for(state="attached")
        assert panel.locator('.resource-history .trend[d*="L"]').count() == 10
        assert panel.locator('.monitor-resources .trend[d*="L"]').count() == 4
        page.locator("#country-events summary").click()
        page.locator("#country-rows tr").first.wait_for()
        names = page.locator("#country-rows td:first-child")
        assert names.all_text_contents() == ["Austria", "Germany", "Switzerland"]
        assert names.last.get_attribute("title") == "CH"
        page.locator('#country-events button[title="Sort by Unassigned HTTP"]').click()
        assert names.all_text_contents() == ["Switzerland", "Germany", "Austria"]
        assert page.locator('#country-events a[href="/logs?log=default"]').is_visible()
        page.locator('#country-events button[title="Sort by Unassigned HTTP"]').click()
        assert page.locator("#country-rows td:nth-child(3)").all_text_contents() == ["3", "2", "1"]
        page.locator("#country-events summary").click()
        for protocol in ('tcp', 'udp'):
            assert 'Total 20 KiB' in panel.locator(f'[data-protocol="{protocol}"][data-kind=upstream]').inner_text()
            assert 'Total 40 KiB' in panel.locator(f'[data-protocol="{protocol}"][data-kind=downstream]').inner_text()
        page.locator('#usage-heading').evaluate("node => node.scrollIntoView({block:'center', behavior:'instant'})")
        top = page.evaluate('window.scrollY')
        assert top > 0
        for period in ('week', 'day'):
            page.locator(f'#http-history a[href="/?period={period}"]').click()
            page.wait_for_url(BASE + '/?period=' + period)
            assert abs(page.evaluate('window.scrollY') - top) <= 1
            assert page.locator('#usage-heading').inner_text() == 'Angie · HTTP history without Management Console'
            for chart in ('HTTP history by host', 'HTTP traffic by host Sent', 'HTTP traffic by host Received'):
                region = page.get_by_role('region', name='Angie · ' + chart, exact=True)
                assert region.is_visible()
                assert region.locator('a[href^="/hosts/"], .status-dot').count() == 0
            assert panel.locator('.monitor-resources .trend[d*="L"]').count() == 4
        assert panel.locator("[data-relay]").is_visible()
        assert "22 MiB RSS" in panel.locator('[data-series="nginx_rss_bytes"]').inner_text()
        assert len(samples) >= 2 and samples[1] - samples[0] > 9.5
        expected = {"received": "2", "received-unit": "MiB/s", "unit": "KiB/s", "latency": "24.5", "server": "2", "active": "15"}
        for field, text in expected.items():
            assert panel.locator(f'[data-metric="{field}"]').text_content() == text
        for name, cpu in {"nginx": "0.07", "ruby_management": "1.20", "ruby_public": "0.00"}.items():
            assert panel.locator(f'[data-resource="{name}"]').inner_text().startswith(cpu + "% CPU")
        for key, expected_value in {"request_mean": "24.5", "websocket_connection_count": "2",
                                    "websocket_handshake_mean": "15", "stream_header_mean": "7"}.items():
            assert panel.locator(f'[data-native="{key}"]').text_content() == expected_value
        assert "should-not-appear" not in panel.inner_text()
        for width in [360, 768, 1024, 1280]:
            page.set_viewport_size({"width":width, "height":920})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.click("#theme")
        assert page.locator("html").get_attribute("data-bs-theme") == "dark"
        mode = "down"
        page.locator('#monitoring[data-state=stale] #monitor-nginx[data-up=false]').wait_for()
        assert panel.locator('[data-metric=active]').text_content() == "—"
        mode = "error"
        page.locator('#monitoring[data-state=unavailable]').wait_for()
        mode = "old"
        page.locator('#monitoring[data-state=stale]').wait_for()
        assert panel.locator('[data-metric=rate]').text_content() == "—"
        assert not panel.locator('.resource-chart .trend[d]').count()
        mode = "live"
        page.locator('#monitoring[data-state=live]').wait_for()

        page.evaluate("""Object.defineProperty(document,'hidden',{value:true, configurable:true});
                         document.dispatchEvent(new Event('visibilitychange'));""")
        paused = len(samples)
        page.wait_for_timeout(2250)
        assert len(samples) == paused
        page.evaluate("delete document.hidden; document.dispatchEvent(new Event('visibilitychange'));")
        page.locator('#monitoring[data-state=live]').wait_for()
        assert len(samples) > paused

        # A pending response must not start a parallel poll.
        mode = "slow"
        with page.expect_request(live):
            pass
        page.wait_for_timeout(2250)
        assert len(pending) == 1
        mode = "error"
        pending.pop().fulfill(status=503, body="Unavailable")

        # Real session loss must clear the private dashboard, including history.
        page.unroute(live, reply)
        context.clear_cookies()
        page.locator('a[href="/login"]').wait_for()
        assert not page.locator('#monitoring, #usage-heading').count()
        assert "dashboard-test" not in page.locator("body").inner_text()
        assert not errors, errors
        print("PASS live Angie status, manager isolation, rate chart, stale samples, retry, pause and session expiry")
        browser.close()


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()
