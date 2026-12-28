"""Live Angie monitoring smoke test. Run python test/monitoring_smoke.py as for browser.py."""
import os
import gzip
from datetime import datetime, timedelta, timezone
import json
import re
import secrets
import socket
import threading
import ssl
import shutil
import tempfile
import time
from http.client import HTTPConnection, RemoteDisconnected
from pathlib import Path

import browser as harness
from browser import BASE, PASSWORD, sync_playwright

try:
    from prometheus_client.parser import text_string_to_metric_families
except ImportError:
    text_string_to_metric_families = None

ADMIN = "metrics-smoke-admin"
DOMAIN = "smoke-monitor.example.test"
HOST = "Synthetic monitoring target"
SERVICE_COUNTER = "youshallnotpass_http_requests_total"
ANGIE_COUNTER = "angie_http_listener_requests_total"


def local_get(port, path, host="127.0.0.1"):
    connection = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", path, headers={"Host": host})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def metric(text, name):
    # A counter split by status class still represents one service total.
    values = re.findall(r"^" + re.escape(name) + r"(?:\{[^\n]*\})?[ \t]+(\S+)", text, re.M)
    assert values, f"Missing {name}"
    return sum(map(float, values))


def expect_silent_close(path, host):
    try:
        local_get(18090, path, host)
    except RemoteDisconnected:
        return
    raise AssertionError("Expected Angie to close the connection without an HTTP response")


def smoke(token):
    token_file = Path(os.environ["YSNP_METRICS_TOKEN_FILE"])
    initial = token_file.read_text().strip()
    rotated = secrets.token_hex(32)
    private = (token, initial, rotated, ADMIN, PASSWORD, DOMAIN)
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.set_default_timeout(12000)
        page.goto(BASE + "/")
        page.fill("#token", token)
        page.fill("#username", ADMIN)
        page.fill("#password", PASSWORD)
        page.fill("#confirm", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")
        page.goto(BASE + "/monitoring")
        for key in ("persist_tls_rejected", "persist_unassigned_http"):
            field = page.locator(f'input[type=checkbox][name="{key}"]')
            assert field.is_checked()
            field.uncheck()
        page.click("#monitoring-collection button")
        page.wait_for_url(BASE + "/monitoring?saved=1")
        page.goto(BASE + "/streams/new")
        assert page.locator("input[name=persist_access_log]").is_checked()
        page.goto(BASE + "/hosts/new")
        page.fill("#f-name", HOST)
        page.fill("#f-domains", DOMAIN)
        page.select_option("#f-type", "dead")
        page.get_by_role("tab", name="SSL/TLS", exact=True).click()
        assert page.is_checked("[name=force_ssl]")
        page.uncheck("[name=force_ssl]")
        page.get_by_role("tab", name="General").click()
        assert page.locator("input[name=persist_access_log]").is_checked()
        page.locator("input[name=persist_access_log]").uncheck()
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/hosts?saved=1")

        status, body = local_get(18889, "/stub_status")
        assert status == 200 and b"Active connections:" in body
        guidance = context.request.get(BASE + "/monitoring", max_redirects=0)
        assert guidance.status == 200
        assert "/metrics" in guidance.text() and "prometheus" in guidance.text().lower()
        assert initial not in guidance.text()
        assert "metrics-key-form" not in guidance.text() and "Token configured" in guidance.text()
        assert context.request.get("http://127.0.0.1:18092/metrics", max_redirects=0).status == 403

        auth = {"Authorization": f"Bearer {initial}", "X-Gate-Scope": "metrics"}
        assert context.request.get(BASE + "/metrics", headers=auth, max_redirects=0).status == 404
        for path in ("/", "/login", "/monitoring/live", "/api/settings", "/metrics/"):
            assert local_get(18092, path)[0] == 404
        assert local_get(18092, "/metrics?token=no")[0] == 403
        assert context.request.post("http://127.0.0.1:18092/metrics", headers=auth).status == 403

        # The exporter has no administrator session, even during rotation.
        anonymous = browser.new_context(ignore_https_errors=True).request

        def scrape(secret=None, denied=False):
            headers = {"Authorization": f"Bearer {secret}"} if secret else {}
            response = anonymous.get("http://127.0.0.1:18092/metrics", headers=headers, max_redirects=0, timeout=2500)
            if denied:
                assert response.status in (401, 403, 404), response.status
                assert SERVICE_COUNTER not in response.text()
                return
            assert response.status == 200, response.status
            assert response.headers["content-type"].startswith("text/plain")
            text = response.text()
            assert all(value not in text for value in private), "Exporter leaked private information"
            if text_string_to_metric_families:
                assert list(text_string_to_metric_families(text))
            assert metric(text, "angie_up") == 1
            assert metric(text, "angie_native_metrics_up") == 1
            for protocol in ("http", "https", "http2", "http3"):
                assert f'angie_http_protocol_requests_total{{protocol="{protocol}"}} ' in text
            assert metric(text, "angie_connections_active") >= 1
            assert "nginx" not in text.lower()
            types = [line.split()[2] for line in text.splitlines() if line.startswith("# TYPE ")]
            assert len(types) == len(set(types)), "Duplicate metric family"
            assert "angie_http_requests_total" in types
            return metric(text, ANGIE_COUNTER), metric(text, SERVICE_COUNTER)

        def live():
            response = context.request.get(BASE + "/monitoring/live", max_redirects=0, timeout=2500)
            assert response.status == 200, response.status
            data = response.json()
            assert data["at"] and data["nginx"]["up"] is True and data["nginx"]["active"] >= 1
            traffic = data["traffic"]
            assert traffic["window_seconds"] == 30
            for key in ("requests_per_second", "bytes_per_second", "client_errors", "server_errors"):
                assert traffic[key] >= 0, key
            assert traffic["average_ms"] is None or traffic["average_ms"] >= 0
            return traffic

        scrape(denied=True)
        scrape(rotated, denied=True)
        first_nginx, first_service = scrape(initial)
        token_file.write_text(rotated)
        scrape(initial, denied=True)
        for endpoint in ("/monitoring", "/monitoring/live"):
            response = anonymous.get(BASE + endpoint, max_redirects=0,
                                     headers={"Authorization": f"Bearer {rotated}"})
            assert response.status in (302, 303, 401, 403, 404), (endpoint, response.status)
        baseline = live()
        assert baseline["requests_per_second"] == baseline["client_errors"] == 0
        nginx, service = scrape(rotated)
        assert nginx >= first_nginx and service == first_service == 0

        start = time.monotonic()
        # Rejections before HTTP must not affect host or default HTTP totals.
        tls = ssl.create_default_context()
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.check_hostname = False
        with socket.create_connection(("127.0.0.1", 18092), timeout=3) as sock:
            try:
                tls.wrap_socket(sock, server_hostname="metrics.example.test")
                raise AssertionError("The metrics port negotiated TLS")
            except ssl.SSLError as exc:
                assert exc.reason in ("WRONG_VERSION_NUMBER", "HTTP_REQUEST"), exc.reason
        for name in ("unknown.example.test", None):
            with socket.create_connection(("127.0.0.1", 18091), timeout=3) as sock:
                try:
                    tls.wrap_socket(sock, server_hostname=name)
                    raise AssertionError("Unexpected TLS handshake")
                except ssl.SSLError as exc:
                    assert "UNRECOGNIZED_NAME" in exc.reason
        count = 4
        expect_silent_close("/unknown", "unassigned.example.test")
        for index in range(count):
            assert local_get(18090, f"/missing-{index}", DOMAIN)[0] == 404
        while time.monotonic() - start < 45:
            current = live()
            new_nginx, new_service = scrape(rotated)
            assert new_nginx >= nginx and new_service >= service
            nginx, service = new_nginx, new_service
            if (current["client_errors"] == count and new_service == count
                    and current["requests_per_second"] > 0 and new_nginx > first_nginx):
                break
            time.sleep(0.2)
        else:
            raise AssertionError(f"Monitoring lagged: {current}, service requests={service}")
        assert time.monotonic() - start < 45
        assert current["server_errors"] == 0
        assert current["received_per_second"] > 0
        assert current["average_ms"] is not None
        snapshot = context.request.get(BASE+"/monitoring/live").json()
        assert "angie" in snapshot
        page.goto(BASE + "/")
        page.locator('[data-host-scope] [data-field="client_errors"]').filter(has_text="4").wait_for()
        unassigned = page.locator('[data-host-scope="default"]')
        assert unassigned.locator("td").nth(6).inner_text() == "1"
        assert unassigned.locator("td").last.get_attribute("data-field") == "bytes"
        # Native totals can precede the buffered security event log.
        while time.monotonic() - start < 45:
            data = context.request.get(BASE+"/monitoring/live").json()
            if data.get("tls_handshakes_rejected") == 2 and data.get("countries", {}).get("ZZ", {}).get("host_4xx") == count:
                break
            time.sleep(0.5)
        info = context.request.get(BASE+"/monitoring/live").json()
        metrics_text = anonymous.get("http://127.0.0.1:18092/metrics", headers={"Authorization": f"Bearer {rotated}"}).text()
        assert metric(metrics_text, "youshallnotpass_unassigned_http_requests_total") == 1
        assert 'youshallnotpass_http_blocked_requests_total{scope="default",reason="unassigned_host",status="444"} 1' in metrics_text
        assert 'youshallnotpass_unassigned_http_responses_total{status_class="Client-Error (4xx)"} 1' in metrics_text
        assert "unassigned.example.test" not in metrics_text
        assert metric(metrics_text, "youshallnotpass_tls_handshakes_rejected_total") == 2
        assert info["tls_handshakes_rejected"] == 2
        expected_counts = {"tls_rejected":2, "unassigned_http":1, "host_4xx":4, "host_5xx":0}
        assert info["countries"] == {"ZZ":expected_counts}
        for event, value in expected_counts.items():
            assert f'youshallnotpass_country_events_total{{country="ZZ",event="{event}"}} {value}' in metrics_text
        assert snapshot["hosts"]["default"]["requests"] == 1
        assert snapshot["hosts"]["default"]["received"] > 0
        for key in ["nginx", "ruby_management", "ruby_public"]:
            for suffix in ["cpu_percent", "rss_bytes"]:
                component = "angie" if key == "nginx" else key
                name = f"youshallnotpass_{component}_{suffix}"
                assert f"# TYPE {name} gauge" in metrics_text
                assert float(metrics_text.split(f"\n{name} ")[1].splitlines()[0]) >= 0
            assert info["system"][key + "_rss_bytes"] > 0
            assert info["system"][key + "_cpu_percent"] >= 0
        assert 'host_name="Synthetic monitoring target",status_class="Client-Error (4xx)"} 4' in metrics_text
        assert info["protocols"]["udp"]["active"] == 0
        assert info["protocols"]["tcp"]["active"] == 0
        page.goto(BASE + "/")
        page.locator('[data-metric="tls-rejected"]').filter(has_text="2").wait_for()
        page.locator("#country-events summary").click()
        page.locator("#country-rows tr").wait_for()
        assert page.locator("#country-rows td").all_text_contents() == ["Unknown or private","2","1","4","0"]
        assert page.locator("#country-rows td").first.get_attribute("title") == "ZZ"
        assert "Angie · Responses by host" in page.locator("#monitoring").inner_text()
        page.goto(BASE + "/hosts")
        page.locator("tr[data-edit] .record-id").first.click()
        assert not page.locator("input[name=persist_access_log]").is_checked()
        assert current["requests_per_second"] == count / current["window_seconds"]
        assert live()["client_errors"] == count
        assert scrape(rotated)[1] == count, "Management probes were counted as service requests"
        folder = Path(os.environ["TMPDIR"])
        raw = list(folder.glob("ysnp-*/access.log"))
        assert len(raw) == 1
        records = [json.loads(line) for line in raw[0].read_text().splitlines()]
        service_events = [r for r in records if r["scope"].startswith("hosts:")]
        assert len(service_events) == count
        assert all("host" not in r and "uri" not in r and "headers" not in r and not r.get("url") for r in service_events)
        def saved_lines():
            saved = context.request.get(BASE + "/logs?log=access&format=lines")
            assert saved.status == 200
            return saved.json()

        assert saved_lines() == []
        assert not list(folder.glob("*/nginx/access.log"))

        # Only the individual host controls persistence.
        switch = page.locator("input[name=persist_access_log]")
        warning = page.locator("#persist-warning").inner_text()
        assert "disk write load" in warning and "IP addresses" in warning
        switch.check()
        page.get_by_role("button", name="Save changes").click()
        page.wait_for_url(BASE + "/hosts?saved=1")
        page.goto(BASE + "/settings")
        page.get_by_role("tab", name="Angie").click()
        monitoring = page.locator("#monitoring-enabled")
        assert not page.locator("input[name=monitoring_enabled]").count() and not switch.count()
        page.locator("#f-geoip_url").evaluate("el => el.value = ''")
        page.fill("#f-log_interval", "1")
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/settings?saved=1")

        # Opt-in takes effect at the next full second.
        time.sleep(1.1)
        expected = local_get(18090, "/folder/file?private=value", DOMAIN)
        assert expected[0] == 404
        local_get(18090, "/.well-known/acme-challenge/demoToken123456789", DOMAIN)
        deadline = time.monotonic() + 10
        while len(lines := saved_lines()) < 2 and time.monotonic() < deadline:
            time.sleep(0.2)
        assert len(lines) == 2, lines
        config, = folder.glob("*/nginx/nginx.conf")
        archive, = (config.parent.parent / 'logs' / 'hosts').glob(f'{DOMAIN}-#*/{DOMAIN}-#*.log')
        content = archive.read_text()
        assert content == ''.join(line for _, line in lines)
        assert f'Z http1.1 {DOMAIN} ZZ 127.0.0.1 GET 404 ' in content
        assert f'http://{DOMAIN}/folder/file' in content, content
        assert '/.well-known/acme-challenge/[redacted]' in content
        assert all(value not in content for value in ("demoToken", "private", ADMIN))
        page.goto(BASE + "/logs?log=access")
        assert page.locator('pre#log-text').text_content() == content
        page.locator('#log-status').filter(has_text='Updated').wait_for()
        assert page.locator('pre#log-text').text_content() == content
        assert not page.locator('table').count()
        yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()
        history = content.replace(content[:10], yesterday)
        rotated_file = archive.with_name(archive.name.replace(content[:10], yesterday) + '.gz')
        rotated_file.write_bytes(gzip.compress(history.encode()))
        rotated_file.chmod(0o600)
        page.click('#log-older')
        page.locator('#log-status').filter(has_text=yesterday).wait_for()
        assert page.locator('pre#log-text').text_content() == history + content
        page.click('#log-live')
        assert page.locator('pre#log-text').text_content() == content

        # Refresh the cursor on every poll, then freeze it on the first click.
        burst = content * 503
        archive.write_text(burst)
        page.goto(BASE + "/logs?log=access")
        page.locator('#log-status').filter(has_text='Updated').wait_for()
        assert page.locator('#log-text').text_content() == content * 250
        for expected_count in (500, 503):
            page.click('#log-older')
            page.wait_for_function("n => document.querySelector('#log-text').textContent.length === n",
                                   arg=len(content) * expected_count)
        assert page.locator('#log-text').text_content() == burst
        page.click('#log-older')
        page.locator('#log-status').filter(has_text=yesterday).wait_for()
        assert page.locator('#log-text').text_content() == history + burst
        archive.write_text(content)
        page.click('#log-live')

        missing = next(line for _, line in lines if ' acme-missing ' in line)
        page.get_by_role('link', name='acme-missing', exact=True).click()
        page.wait_for_url('**/logs?*search=acme-missing')
        assert page.locator('#log-text').text_content() == missing
        page.click('#log-older')
        page.locator('#log-status').filter(has_text=yesterday).wait_for()
        assert page.locator('#log-text').text_content() == missing.replace(content[:10], yesterday) + missing
        page.click('#log-live')

        examples = page.get_by_role('button', name='Search examples')
        examples.hover()
        page.get_by_role('tooltip').filter(has_text='Spaces mean AND').wait_for()
        search = page.locator('#log-search')
        query = 'http1.1 zz 4XX -challenge | US 5**'
        search.fill(query)
        search.press('Enter')
        page.wait_for_url('**/logs?*search=*')
        filtered = next(line for _, line in lines if '/folder/file' in line)
        assert page.locator('#log-text').text_content() == filtered
        page.locator('#log-status').filter(has_text='Updated').wait_for()
        assert page.locator('#log-text').text_content() == filtered
        page.click('#log-older')
        page.locator('#log-status').filter(has_text=yesterday).wait_for()
        assert page.locator('#log-text').text_content() == filtered.replace(content[:10], yesterday) + filtered
        page.click('#log-live')
        assert search.input_value() == query
        assert page.locator('#log-text').text_content() == filtered

        raw_log = Path(re.search(r"access_log ([^; ]+/access.log) safe", config.read_text())[1])
        assert raw_log.is_file()
        old_log = raw_log.with_name("access.log.old")
        old_log.write_text("stale")

        def set_monitoring(enabled):
            page.goto(BASE + "/monitoring")
            assert monitoring.is_checked() != enabled
            monitoring.set_checked(enabled)
            page.click("#monitoring-collection button")
            if not enabled:
                dialog = page.locator("#action-dialog")
                assert "stops all access logs" in dialog.inner_text()
                dialog.locator("[value=cancel]").click()
                page.locator('#monitoring-enabled:checked').wait_for(state='attached')
                assert monitoring.is_checked() and raw_log.is_file()
                monitoring.uncheck()
                page.click("#monitoring-collection button")
                dialog.locator("[value=accept]").click()
            page.wait_for_url(BASE + "/monitoring?saved=1")
            assert monitoring.is_checked() == enabled

        set_monitoring(False)
        assert not raw_log.exists() and not old_log.exists()
        assert "Access logs are paused" in page.locator("body").inner_text()
        config, = folder.glob("*/nginx/nginx.conf")
        directives = re.findall(r"^\s*access_log\s+([^;]+);", config.read_text(), re.M)
        assert set(directives) == {"off"}, directives
        assert "error_log stderr info;" not in config.read_text()
        headers = {"Authorization": f"Bearer {rotated}"}
        for auth in ({}, headers):
            response = anonymous.get("http://127.0.0.1:18092/metrics", headers=auth, max_redirects=0)
            assert response.status == 404 and SERVICE_COUNTER not in response.text()
        assert context.request.get(BASE + "/monitoring/live", max_redirects=0).status == 404
        assert context.request.get(BASE + "/logs?log=access&format=lines", max_redirects=0).status == 204

        # A fresh management login and the existing host still work without monitoring.
        context.clear_cookies()
        page.goto(BASE + "/")
        page.wait_for_url(BASE + "/login")
        page.fill("#username", ADMIN)
        page.fill("#password", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")
        assert ADMIN in page.locator("body").inner_text()
        dashboard = page.locator('#monitoring, script[src*="monitoring.js"]')
        assert dashboard.count() == 0
        for index in range(8):
            assert local_get(18090, f"/disabled-{index}", DOMAIN) == expected

        assert not raw_log.exists() and not old_log.exists()
        assert archive.read_text() == content
        set_monitoring(True)
        assert raw_log.is_file()
        page.goto(BASE + "/hosts")
        page.locator("tr[data-edit] .record-id").first.click()
        assert switch.is_checked(), "Host access log preference was lost"
        assert "access.log safe" in config.read_text()
        page.goto(BASE + "/")
        page.locator("#monitoring").wait_for()
        assert dashboard.count() == 2
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            response = context.request.get(BASE + "/monitoring/live", max_redirects=0)
            assert response.status == 200
            sample = response.json()
            if sample["nginx"]["up"] and sample.get("traffic"):
                break
            time.sleep(0.2)
        else:
            raise AssertionError("Monitoring did not resume")
        resumed = scrape(rotated)[1]
        assert resumed in (0, count + 1), "Requests from the disabled interval were counted"
        assert saved_lines() == lines

        # Only a new request should advance the counter and reach the archive.
        time.sleep(1.1)
        assert local_get(18090, "/resumed", DOMAIN) == expected
        deadline = time.monotonic() + 10
        while len(saved := saved_lines()) < 3 and time.monotonic() < deadline:
            time.sleep(0.2)
        assert len(saved) == 3 and lines[0] in saved, saved
        while scrape(rotated)[1] == resumed and time.monotonic() < deadline:
            time.sleep(0.2)
        assert scrape(rotated)[1] == resumed + 1
        # Reserve a port without listening so Angie itself generates the 502.
        with socket.socket() as offline:
            offline.bind(("127.0.0.1", 0))
            page.goto(BASE + "/hosts/new")
            page.fill("#f-name", "Offline backend")
            page.fill("#f-domains", "offline.example.test")
            page.fill("#f-target", "127.0.0.1")
            page.fill("#f-port", str(offline.getsockname()[1]))
            page.get_by_role("tab", name="SSL/TLS", exact=True).click()
            page.uncheck("[name=force_ssl]")
            page.get_by_role("button", name="Save changes").click()
            harness.confirm_action(page)
            page.wait_for_url(BASE + "/hosts?saved=1")
            assert local_get(18090, "/", "offline.example.test")[0] == 502
            # The same status returned by an actual backend must still count.
            offline.listen()
            offline.settimeout(4)
            def respond():
                with offline.accept()[0] as client:
                    client.settimeout(3)
                    client.recv(4096)
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            worker = threading.Thread(target=respond)
            worker.start()
            assert local_get(18090, "/", "offline.example.test")[0] == 502
            worker.join()
        page.goto(BASE + "/")
        page.locator("#country-events summary").click()
        page.locator("#country-rows td:last-child").filter(has_text=re.compile("^1$")).wait_for(timeout=22000)
        # The country log runs every second in this fixture. The native
        # counters update on their own five-second clock.
        expected_class = 'host_name="Offline backend",status_class="Server-Error (5xx)"} 2'
        deadline = time.monotonic() + 10
        while True:
            metrics_text = anonymous.get("http://127.0.0.1:18092/metrics", headers=headers).text()
            if expected_class in metrics_text or time.monotonic() >= deadline:
                break
            time.sleep(0.25)
        assert 'youshallnotpass_country_events_total{country="ZZ",event="host_5xx"} 1' in metrics_text
        assert expected_class in metrics_text
        page.goto(BASE + "/monitoring")
        for key in ("persist_tls_rejected", "persist_unassigned_http"):
            field = page.locator(f'input[type=checkbox][name="{key}"]')
            assert not field.is_checked()
            field.check()
        page.click("#monitoring-collection button")
        page.wait_for_url(BASE + "/monitoring?saved=1")
        time.sleep(1.1)
        expect_silent_close("/?token=hidden", "unknown.example.test")
        with socket.create_connection(("127.0.0.1", 18091), timeout=3) as sock:
            try:
                tls.wrap_socket(sock, server_hostname="unknown.example.test")
                raise AssertionError("Unexpected TLS handshake")
            except ssl.SSLError as exc:
                assert "UNRECOGNIZED_NAME" in exc.reason
        for kind, filename, expected in (("default", "unassigned-http", "ZZ 127.0.0.1 GET 444 0 angie reason=unassigned_host"),
                                         ("tls_rejected", "tls-rejected", "TLS rejected ZZ 127.0.0.1  No matching HTTPS host (SNI missing or unrecognized)")):
            page.goto(BASE + "/logs?log=" + kind)
            log = page.locator("#log-text")
            log.filter(has_text=expected).wait_for()
            contents = (config.parent.parent / "logs" / "nginx" / (filename + ".log")).read_text()
            assert log.text_content() == contents
            assert len(contents.splitlines()) == 1 and "hidden" not in contents and contents.rstrip().endswith(
                ("sni=" if kind == "tls_rejected" else "host=") + "unknown.example.test")
        with socket.create_connection(("127.0.0.1", 18090), timeout=3) as sock:
            sock.sendall(b"GET\r\n\r\n")
            assert sock.recv(64) == b""
        page.goto(BASE + "/logs?log=default")
        page.get_by_role("link", name="invalid_request", exact=True).click()
        log = page.locator("#log-text")
        log.filter(has_text="444 0 angie reason=invalid_request").wait_for()
        assert "reason=unassigned_host" not in log.text_content()
        page.get_by_role("link", name="unassigned_host", exact=True).click()
        log.filter(has_text="444 0 angie reason=unassigned_host").wait_for()
        assert "reason=invalid_request" not in log.text_content()
        expected = 'youshallnotpass_http_blocked_requests_total{scope="default",reason="invalid_request",status="444"} 1'
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            metrics_text = anonymous.get("http://127.0.0.1:18092/metrics", headers=headers).text()
            if expected in metrics_text:
                break
            time.sleep(0.25)
        assert expected in metrics_text
        browser.close()
        print("PASS exporter authentication, rotation, privacy, live counters, access logs and monitoring toggle")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory).resolve() / "metrics-token"
        path.write_text(secrets.token_hex(32) + "\n")
        os.environ["YSNP_METRICS_TOKEN_FILE"] = str(path)
        os.environ["TMPDIR"] = str(path.parent)
        tempfile.tempdir = None  # Let the harness create its data directory under this test's TMPDIR.
        harness.smoke = smoke
        harness.run()
