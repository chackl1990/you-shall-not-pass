"""Live Nginx monitoring smoke test. Run python test/monitoring_smoke.py as for browser.py."""
import os
import json
import re
import secrets
import shutil
import tempfile
import time
from http.client import HTTPConnection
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
NGINX_COUNTER = "nginx_http_requests_total"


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
        page.goto(BASE + "/hosts/new")
        page.fill("#f-name", HOST)
        page.fill("#f-domains", DOMAIN)
        page.select_option("#f-type", "dead")
        assert not page.locator("input[name=persist_access_log]").is_checked()
        page.get_by_role("button", name="Save changes").click()
        page.wait_for_url(BASE + "/hosts?saved=1")

        status, body = local_get(18889, "/stub_status")
        assert status == 200 and b"Active connections:" in body
        guidance = context.request.get(BASE + "/monitoring", max_redirects=0)
        assert guidance.status == 200
        assert "/metrics" in guidance.text() and "prometheus" in guidance.text().lower()
        assert initial not in guidance.text()
        assert context.request.get(BASE + "/metrics", max_redirects=0).status == 403

        # The exporter has no administrator session, even during rotation.
        anonymous = browser.new_context(ignore_https_errors=True).request

        def scrape(secret=None, denied=False):
            headers = {"Authorization": f"Bearer {secret}"} if secret else {}
            response = anonymous.get(BASE + "/metrics", headers=headers, max_redirects=0, timeout=2500)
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
            assert metric(text, "nginx_up") == 1
            assert metric(text, "nginx_connections_active") >= 1
            return metric(text, NGINX_COUNTER), metric(text, SERVICE_COUNTER)

        def live():
            response = context.request.get(BASE + "/monitoring/live", max_redirects=0, timeout=2500)
            assert response.status == 200, response.status
            data = response.json()
            assert data["at"] and data["nginx"]["up"] is True and data["nginx"]["active"] >= 1
            traffic = data["traffic"]
            assert traffic["window_seconds"] == 15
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
        count = 4
        for index in range(count):
            assert local_get(18090, f"/missing-{index}", DOMAIN)[0] == 404
        while time.monotonic() - start < 32:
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
        assert time.monotonic() - start < 32
        assert current["server_errors"] == 0
        assert current["average_ms"] is not None
        info = context.request.get(BASE+"/monitoring/live").json()
        metrics_text = anonymous.get(BASE + "/metrics", headers={"Authorization": f"Bearer {rotated}"}).text()
        for key in ["nginx", "ruby_management", "ruby_public"]:
            for suffix in ["cpu_percent", "rss_bytes"]:
                name = f"youshallnotpass_{key}_{suffix}"
                assert f"# TYPE {name} gauge" in metrics_text
                assert float(metrics_text.split(f"\n{name} ")[1].splitlines()[0]) >= 0
            assert info["system"][key + "_rss_bytes"] > 0
            assert info["system"][key + "_cpu_percent"] >= 0
        assert 'host_name="Synthetic monitoring target",status_class="Client-Error (4xx)"} 4' in metrics_text
        assert info["protocols"]["udp"]["active"] == 0
        assert info["protocols"]["tcp"]["active"] == 0
        page.goto(BASE + "/")
        page.locator('[data-host-scope] [data-field="client_errors"]').filter(has_text="4").wait_for()
        assert "Nginx · Responses by host" in page.locator("#monitoring").inner_text()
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
        assert all("host" not in r and "uri" not in r and "headers" not in r for r in service_events)
        def saved_lines():
            saved = context.request.get(BASE + "/logs?log=saved_access&format=lines")
            assert saved.status == 200
            return saved.json()

        assert saved_lines() == []
        assert not list(folder.glob("*/nginx/access.log"))

        # The old live view and traffic counters do not imply disk storage.
        # Enable both switches and check what reaches SQLite via the log API.
        switch = page.locator("input[name=persist_access_log]")
        assert "Global setting off" in page.locator("#persist-hint").inner_text()
        switch.check()
        page.get_by_role("button", name="Save changes").click()
        page.wait_for_url(BASE + "/hosts?saved=1")
        page.goto(BASE + "/settings")
        page.get_by_role("tab", name="Nginx").click()
        assert not switch.is_checked()
        warning = page.locator("#persist-warning").inner_text()
        assert "disk write load" in warning and "IP addresses" in warning
        switch.check()
        page.fill("#f-log_interval", "1")
        page.get_by_role("button", name="Save changes").click()
        page.wait_for_url(BASE + "/settings?saved=1")
        assert switch.is_checked()

        # Opt-in takes effect at the next full second.
        time.sleep(1.1)
        assert local_get(18090, "/secret-path?private=value", DOMAIN)[0] == 404
        deadline = time.monotonic() + 10
        while not (lines := saved_lines()) and time.monotonic() < deadline:
            time.sleep(0.2)
        assert len(lines) == 1, lines
        stamp, message = lines[0]
        assert stamp > 0 and HOST in message and "127.0.0.1" in message
        assert "GET" in message and "404" in message
        assert all(value not in message for value in ("secret-path", "private", DOMAIN, ADMIN))
        browser.close()
        print("PASS exporter authentication, rotation, privacy, Nginx status, live counters and opt-in access logs")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory).resolve() / "metrics-token"
        path.write_text(secrets.token_hex(32) + "\n")
        os.environ["YSNP_METRICS_TOKEN_FILE"] = str(path)
        os.environ["TMPDIR"] = str(path.parent)
        harness.smoke = smoke
        harness.run()
