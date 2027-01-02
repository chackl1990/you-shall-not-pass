#!/usr/bin/env python3
"""Run the console smoke cases against a disposable, offline local image."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "ysnp:local"


def upstream_form_check(page):
    # Exercise the real differential form serializer without contacting a server.
    page.set_content("""
    <form data-sealed data-kind="hosts">
      <div data-routine></div>
      <input name="id" value="42">
      <input name="target" value="192.0.2.20">
      <input name="scheme" value="http"><input name="port" value="81">
      <input type="hidden" name="upstream_verify" value="0">
      <input type="checkbox" name="upstream_verify" value="1" checked>
      <input type="hidden" name="upstream_insecure" value="0">
      <input type="checkbox" name="upstream_insecure" value="1">
    </form>""")
    page.add_script_tag(path=str(ROOT / "rust/src/bin/ysnp-management/forms.js"))
    form = page.locator("form")
    fields = "() => [...new FormData(document.querySelector('form'))]"
    assert page.evaluate(fields) == [["id", "42"]]
    form.locator("[name=scheme]").fill("https")
    form.locator("[name=port]").fill("5001")
    expected = [["id", "42"], ["scheme", "https"], ["port", "5001"]]
    assert page.evaluate(fields) == expected + [
        ["upstream_verify", "0"], ["upstream_verify", "1"], ["upstream_insecure", "0"]]
    form.locator("[type=checkbox][name=upstream_verify]").uncheck()
    form.locator("[type=checkbox][name=upstream_insecure]").check()
    assert page.evaluate(fields) == expected + [
        ["upstream_verify", "0"], ["upstream_insecure", "0"], ["upstream_insecure", "1"]]
    print("PASS HTTPS switch preserves explicit verification and acknowledgement")


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Site:
    def __init__(self):
        self.project = "ysnp-check-" + secrets.token_hex(12)
        self.admin, self.metrics = port(), port()
        while self.admin == self.metrics:
            self.metrics = port()
        # Compose must not load a production .env, source mount, published
        # service port, project or credentials. All test state is anonymous.
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("YSNP_", "GATE_", "NRG_", "COMPOSE_"))}
        self.env["COMPOSE_DISABLE_ENV_FILE"] = "1"
        self.override = f"""services:
  ysnp:
    restart: "no"
    environment:
      YSNP_PORTAL_WORKERS: "2"
      YSNP_METRICS_PUBLIC_PORT: "{self.metrics}"
    ports: !override
      - "127.0.0.1:{self.admin}:81"
      - "127.0.0.1:{self.metrics}:82"
    volumes: !reset []
    tmpfs:
      - /data:rw,noexec,nosuid,nodev,size=64m,mode=0700
      - /var/lib/ysnp-console:rw,noexec,nosuid,nodev,size=4m,uid=110,gid=110,mode=0700
      - /var/lib/ysnp-gateway:rw,noexec,nosuid,nodev,size=4m,uid=111,gid=111,mode=0700
      - /var/lib/ysnp-updates:rw,noexec,nosuid,nodev,size=4m,mode=0700
networks:
  default:
    internal: true
"""

    def compose(self, *args, check=True):
        return subprocess.run(
            ["docker", "compose", "--env-file", "/dev/null", "-p", self.project,
             "-f", "compose.yaml", "-f", "-", *args],
            cwd=ROOT, env=self.env, input=self.override, text=True, timeout=120,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check)

    def verify(self):
        cfg = json.loads(self.compose("config", "--format", "json").stdout)
        ysnp = cfg["services"]["ysnp"]
        mounts = {x.split(":", 1)[0] for x in ysnp["tmpfs"]}
        ports = {(p.get("host_ip"), p["target"], int(p["published"])) for p in ysnp["ports"]}
        if (cfg["name"] != self.project or set(cfg["services"]) != {"ysnp"}
                or set(cfg["networks"]) != {"default"}
                or cfg["networks"]["default"].get("name") != self.project + "_default"
                or cfg["networks"]["default"].get("internal") is not True
                or cfg["networks"]["default"].get("external")
                or ysnp.get("image") != IMAGE or not ysnp.get("read_only")
                or any(ysnp.get(k) for k in ("volumes", "volumes_from", "build", "secrets", "configs",
                                             "privileged", "network_mode", "devices", "container_name"))
                or not {"/data", "/run/ysnp-jobs", "/var/lib/ysnp-updates"} <= mounts
                or ports != {("127.0.0.1", 81, self.admin), ("127.0.0.1", 82, self.metrics)}):
            raise RuntimeError("Unexpected local test configuration")

    def ready(self):
        cmd = ["exec", "-T", "ysnp", "/usr/local/bin/ysnp-management"]
        end = time.monotonic() + 120
        while self.compose(*cmd, "healthcheck", check=False).returncode:
            if time.monotonic() >= end:
                raise RuntimeError("Gateway did not start")
            time.sleep(2)
        token = self.compose(*cmd, "setup-token").stdout.strip()
        if not re.fullmatch(r"[a-zA-Z0-9_-]{43,64}", token):
            raise RuntimeError("No disposable setup token")
        return token


def accept(page, selector, password):
    page.locator(selector).click()
    dialog = page.locator("#credential-dialog")
    dialog.locator("#credential-password").fill(password)
    with page.expect_navigation(wait_until="domcontentloaded",timeout=90000):
        dialog.locator('[value=accept]').click()


def metrics_policy(page, base, endpoint, password):
    def scrape(headers=None):
        response = page.context.request.get(endpoint, headers=headers or {}, max_redirects=0, timeout=30000)
        return response.status

    page.goto(base + "/monitoring")
    page.get_by_text("Prometheus access", exact=True).wait_for()
    assert page.locator("form[action='/monitoring']").count() == 1
    assert page.locator("#monitoring-settings button[type=submit]").all_inner_texts() == ["Save"]
    assert page.inner_text("[data-metrics-url]") == endpoint
    key = page.input_value("#metrics-key")
    assert len(key) >= 32 and page.is_checked("#metrics-key-required")
    assert scrape() == 403
    assert scrape({"Authorization": "Bearer " + key}) == 200
    page.uncheck("#metrics-key-required")
    accept(page, "#monitoring-settings button[type=submit]", password)
    assert page.url == base + "/monitoring?saved=1"
    assert key not in page.content() and scrape() == 200
    page.goto(base + "/lists/new")
    page.fill("#list-editor [name=name]", "Monitoring clients")
    page.fill("#entries", "192.0.2.0/24")
    page.click("#add-entries")
    page.wait_for_selector("#selected-entries button")
    accept(page, "#list-editor button[type=submit]", password)
    assert page.url == base + "/lists?saved=1"
    page.goto(base + "/monitoring")
    allow = page.locator("#metrics-sources")
    allow.get_by_role("searchbox").fill("Monitoring")
    box = allow.get_by_role("checkbox", name="Monitoring clients")
    box.check()
    accept(page, "#monitoring-settings button[type=submit]", password)
    assert page.url == base + "/monitoring?saved=1" and box.is_checked()
    spoof = {"X-Forwarded-For": "192.0.2.1", "X-Real-IP": "192.0.2.1", "X-Gate-IP": "192.0.2.1"}
    assert scrape(spoof) == 403
    box.uncheck()
    accept(page, "#monitoring-settings button[type=submit]", password)
    assert not box.is_checked() and scrape() == 200
    page.check("#metrics-key-required")
    accept(page, "#monitoring-settings button[type=submit]", password)
    assert page.input_value("#metrics-key") == key and scrape() == 403
    print("PASS metrics key, client address restrictions and spoofed headers")


def monitor_pause(page, base, endpoint, password):
    page.goto(base + "/monitoring")
    enabled = page.locator("#monitoring-enabled")
    assert enabled.is_checked()
    key = page.input_value("#metrics-key")
    save = "#monitoring-settings button[type=submit]"
    dialog = page.locator("#credential-dialog")
    enabled.uncheck()
    page.click(save)
    assert "stops all access logs" in dialog.inner_text()
    dialog.locator("[value=cancel]").click()
    dialog.wait_for(state="detached")
    page.reload()
    assert enabled.is_checked()
    enabled.uncheck()
    accept(page, save, password)
    assert not enabled.is_checked()
    http = page.context.request
    assert http.get(endpoint, headers={"Authorization":"Bearer "+key}).status == 404
    assert http.get(base+"/monitoring/live", max_redirects=0).status == 404
    assert http.get(base+"/logs?log=access&format=lines", max_redirects=0).status == 204
    page.goto(base+"/logs?log=access")
    assert "Access logs are paused" in page.inner_text("body")
    page.goto(base+"/")
    assert not page.locator("#monitoring").count()
    page.goto(base + "/monitoring")
    enabled.check()
    accept(page, save, password)
    assert enabled.is_checked()
    assert http.get(endpoint, headers={"Authorization":"Bearer "+key}).status == 200
    print("PASS pause, resume and private exporter")


def failed_login(browser, base):
    # A fresh context has neither a session nor the setup cookies.
    guest = browser.new_page(ignore_https_errors=True, accept_downloads=False)
    try:
        guest.goto(base + "/login")
        guest.fill("#username", "test-admin")
        guest.fill("#password", secrets.token_urlsafe(27))
        with guest.expect_navigation(wait_until="domcontentloaded", timeout=90000) as navigation:
            guest.locator("form[data-login] button[type=submit]").click()
        response = navigation.value
        assert response.status == 403 and response.request.method == "POST"
        timing = response.request.timing
        assert timing["responseStart"] - timing["requestStart"] >= 5000
        assert guest.get_by_role("alert").count() == 1
        assert guest.locator("form[data-login] button[type=submit]").is_enabled()
        print("PASS failed login waits before headers and offers a fresh form")
    finally:
        guest.close()


def log_views(page, base):
    # Fill the real log window without seeding personal data in the archive.
    def populate(route):
        response = route.fetch()
        assert response.status == 200
        text = response.text()
        text, count = re.subn(r'(<pre id="log-text"[^>]*>).*?</pre>',
                              lambda m: m[1] + "test line\n" * 250 + "</pre>", text, flags=re.S)
        assert count == 1
        route.fulfill(response=response, body=text)

    views = re.compile(r"/logs[?]log=(access|access_allow|access_blocked|default|errors)$")
    page.route(views, populate)
    try:
        for kind in ("access", "access_allow", "access_blocked", "default", "errors"):
            page.goto(base + "/logs?log=" + kind)
            page.wait_for_function("""() => {
                const b = document.getElementById('log-text');
                return b.scrollTop > 0 && b.scrollHeight - b.clientHeight - b.scrollTop < 2;
            }""")
            assert page.locator("#log-follow").is_checked()
            assert page.get_by_role("link", name="acme-ruby", exact=True).count() == 0
            assert page.get_by_role("link", name="Access", exact=True).is_visible()
            assert page.get_by_role("link", name="Access Blocked", exact=True).count() == 0
            if kind.startswith("access"):
                decision = page.locator("#access-decision")
                assert decision.input_value() == kind
                assert decision.locator("option").all_text_contents() == ["All", "Blocked", "Allowed"]
            page.locator("#log-follow").uncheck()
    finally:
        page.unroute(views, populate)
    page.goto(base + "/logs?log=access")
    for value in ("access_blocked", "access_allow"):
        page.select_option("#access-decision", value, force=True)
        page.fill("#ip", "192.0.2.1")
        page.fill("#log-search", "403")
        with page.expect_navigation(wait_until="domcontentloaded"):
            page.locator("#log-filters button[type=submit]").click()
        assert page.locator("#access-decision").input_value() == value
        assert page.locator("#ip").input_value() == "192.0.2.1"
        assert page.locator("#log-search").input_value() == "403"
    page.get_by_role("link", name="Reset filters").click()
    assert page.locator("#access-decision").input_value() == "access"
    print("PASS unified access decisions and independent auto-scroll including unassigned HTTP")


def service_editors(page, base):
    def tab(name):
        page.get_by_role("tab", name=name, exact=True).click()

    def login(mode):
        page.select_option("#f-login", mode, force=True)

    for kind in ("hosts", "streams"):
        page.goto(base + "/" + kind + "/new")
        editor = page.locator("form.resource-editor")
        assert editor.locator("[data-field]:not(:has(.field-info))").count() == 0
        tab("Login")
        assert page.locator("[data-field=login]").is_visible()
        assert page.locator("[data-field=bypass_ids]:visible, #panel-protection:visible").count() == 0
        login("gui")
        assert page.locator("[data-field=user_list_ids]").is_visible()
        assert page.locator("[data-field=bypass_ids]").is_visible()
        if kind == "streams":
            tab("General")
            assert page.locator("#f-auth_domain").is_visible()
            tab("Login")
            login("none")
            tab("General")
            assert page.locator("#f-auth_domain").is_hidden()
            assert page.locator("#f-timeout").is_hidden()
            assert page.locator("#f-connection_limit").is_visible()
            continue
        page.check("#f-forward_auth")
        login("none")
        assert page.locator("#f-forward_auth").is_hidden()
        assert not page.is_checked("#f-forward_auth")
        login("gui")
        assert not page.is_checked("#f-forward_auth")
        login("none")
        tab("Pages")
        for key in ("maintenance_enabled", "offline_action", "error_page_mode"):
            assert editor.locator("[data-field=" + key + "]").is_visible()
        tab("Filters")
        assert editor.locator("#filter-order").is_visible()
        tab("Advanced")
        page.locator("[data-help=proxy_request_buffering]").click()
        assert not page.is_checked("#f-proxy_request_buffering")
        tip = page.get_by_role("tooltip")
        assert tip.inner_text().startswith("proxy_request_buffering off:")
        page.keyboard.press("Escape")
        assert tip.is_hidden() and editor.is_visible()
        timeout = editor.locator("#f-proxy_read_timeout")
        timeout.fill("0ms")
        assert timeout.evaluate("el => !el.validity.valid")
        timeout.fill("60m")
        warning = editor.locator("[data-timeout-warning=proxy_read_timeout]")
        assert warning.is_hidden()
        timeout.fill("2s")
        assert warning.is_visible() and "3600s to 2s" in warning.inner_text()
        editor.locator("[data-tuning=proxy_read_timeout] input[type=checkbox]").uncheck()
        assert "3600s to 60s" in warning.inner_text()
        editor.locator("[data-help=proxy_read_timeout]").hover()
        assert tip.inner_text().startswith("proxy_read_timeout 60s:")
        page.click("#location-add")
        assert page.locator("#location-rows [data-help=path]").is_visible()
        assert page.locator("#location-rows [data-help=forward_auth]").count() == 1
    page.goto(base + "/logs?log=access")
    sources = page.locator('nav[aria-label="Log sources"]').inner_text().splitlines()
    assert "Public" in sources and "Unassigned" in sources
    assert "Hourly error totals" not in sources
    print("PASS service field help, login controls, pages, filters, timeout safeguards and log navigation")


def buffering_editor(page, base):
    page.goto(base + "/hosts/new")
    page.get_by_role("tab", name="Advanced", exact=True).click()
    request = page.locator("#f-proxy_request_buffering")
    response = page.locator("#f-proxy_buffering")
    size = page.locator("#f-client_body_buffer_size")
    limit = page.locator("#f-client_max_body_size")
    upload = page.locator('[data-upload-preset="upload"]')
    assert request.is_visible() and response.is_visible()
    assert not request.is_checked() and not response.is_checked()
    assert size.is_disabled() and size.input_value() == "Off" and upload.is_disabled()
    assert limit.is_editable() and limit.input_value() == "100m"
    limit.fill("2g")
    response.check()
    assert size.is_disabled()
    request.check()
    assert size.is_editable() and size.input_value() == "128k"
    upload.click()
    assert size.input_value() == "256k"
    request.uncheck()
    assert size.is_disabled() and size.input_value() == "Off"
    assert response.is_checked() and limit.input_value() == "2g"
    tuning = json.loads(page.locator("#f-tuning").input_value())
    assert tuning["client_body_buffer_size"] == {"enabled": False, "value": "128k"}
    assert tuning["client_max_body_size"] == {"enabled": True, "value": "2g"}
    request.check()
    assert size.input_value() == "128k"
    size.fill("512k")
    assert json.loads(page.locator("#f-tuning").input_value())["client_body_buffer_size"]["value"] == "512k"
    page.locator('[data-upload-preset="streaming"]').click()
    assert not request.is_checked() and response.is_checked() and size.is_disabled()
    print("PASS independent buffering switches, size reset and upload limit")


def request_filter_editor(page, base):
    page.goto(base + "/filters/new")
    editor = page.locator("#record-editor:modal #filter-editor")
    paths = editor.locator("#filter-rows [data-pattern]")
    assert paths.count() == 1 and paths.first.is_visible()
    editor.locator("#filter-examples summary").click()
    editor.locator("#filter-php-example").click()
    assert paths.first.input_value() == "/health.php"
    paths.last.fill("*.php\n\n*.php5")
    editor.locator('[data-layout="single"]').click()
    assert paths.count() == 3
    sensitive = editor.locator("#filter-rows input[type=checkbox]")
    assert sensitive.first.is_checked() and sensitive.first.is_enabled()
    assert sensitive.last.is_disabled() and not sensitive.last.is_checked()
    action = editor.locator("#filter-rows select").last
    action.select_option("allow", force=True)
    assert sensitive.last.is_enabled() and sensitive.last.is_checked()
    for blocking in ("not_found", "drop", "deny"):
        action.select_option(blocking, force=True)
        assert sensitive.last.is_disabled() and not sensitive.last.is_checked()
    assert sensitive.last.is_disabled() and not sensitive.last.is_checked()
    editor.locator('[data-layout="list"]').click()
    assert paths.count() == 2
    data = json.loads(editor.locator('[name=filter_rules]').input_value())
    assert [(r["pattern"], r["action"], r["case_sensitive"]) for r in data] == [
        ("/health.php", "allow", True), ("*.php", "deny", False), ("*.php5", "deny", False)]
    paths.last.fill("\n".join(f"/file{i}" for i in range(64)))
    assert not paths.last.evaluate("field => field.checkValidity()")
    assert editor.locator("#filter-add").is_disabled()
    print("PASS request filter overlay, example, per-rule settings and list limit")


def country_settings(page, base, password):
    def network():
        page.goto(base + "/settings")
        page.get_by_role("tab", name="Network", exact=True).click()

    network()
    source = page.locator("#f-geoip_source")
    assert source.input_value() == "dbip"
    assert page.locator("#f-geoip_interval_hours").count() == 0
    assert "every 24 hours" in page.locator("[data-field=geoip_source]").inner_text()
    assert page.locator("#f-geoip_url").is_hidden()
    source.select_option("mmdb", force=True)
    assert page.locator("#f-geoip_url").is_visible()
    for choice in ("ipdeny", "paused", "dbip"):
        source.select_option(choice, force=True)
        assert page.locator("#f-geoip_url").is_hidden()
        accept(page, 'form[data-kind="settings"] button[type=submit]', password)
        network()
        assert source.input_value() == choice
    print("PASS daily country providers, default, custom URL and paused updates")


def dns_settings(page, base, password):
    page.goto(base + "/settings")
    page.get_by_role("tab", name="VictoriaLogs", exact=True).click()
    for field in ("send", "local", "verify"):
        assert page.is_checked("#f-vl_" + field)
    for field in ("enabled", "read"):
        assert not page.is_checked("#f-vl_" + field)
    assert page.get_by_role("button", name="Test connection", exact=True).is_visible()
    page.get_by_role("tab", name="Network", exact=True).click()
    servers = page.locator("#f-dns_servers")
    grace = page.locator("#f-proxy_dns_grace")
    assert servers.input_value().splitlines() == ["1.1.1.1", "8.8.8.8", "local"]
    assert grace.input_value() == "300"
    servers.fill("local\n192.0.2.1\n2001:db8::1")
    grace.fill("42")
    accept(page, 'form[data-kind="settings"] button[type=submit]', password)
    page.goto(base + "/settings")
    assert servers.input_value().splitlines() == ["local", "192.0.2.1", "2001:db8::1"]
    assert grace.input_value() == "42"
    print("PASS resolver order and trusted proxy grace persist")
    # Applying settings flushes the previous batch, including the GET above.
    assert page.goto(base + "/logs?log=management").status == 200
    notices = page.locator("#log-text").inner_text()
    assert " · default · " not in notices
    assert "GET /settings" not in notices and " management " not in notices
    revision = page.locator("#log-text").get_attribute("data-revision")
    assert re.fullmatch(r"[a-f0-9]{64}", revision)
    refresh = base + "/logs?log=management&format=lines&window=1&revision="
    for _ in range(2):
        result = page.request.get(refresh + revision).json()
        if result == {"unchanged": True}:
            break
        revision = result["revision"]  # An update may have arrived after the settings change.
    assert result == {"unchanged": True}
    assert "lines" in page.request.get(refresh.replace("log=management", "log=relay") + revision).json()
    assert page.goto(base + "/logs?log=access&scope=admin").status == 200
    assert page.locator("#scope option:checked").text_content() == "Management"
    entries = page.locator("#log-text").inner_text()
    assert re.search(r" management [A-Z]{2} [0-9a-fA-F.:]+ GET 200 [0-9]+ /settings", entries)
    assert "unassigned-http" not in entries
    assert page.goto(base + "/logs?log=access_blocked&scope=admin").status == 200
    blocked = page.locator("#log-text").inner_text()
    assert len(re.findall(r" management [A-Z]{2} [0-9a-fA-F.:]+ POST 403 [0-9]+ access-denied /login$", blocked, re.M)) == 1
    print("PASS management access is separate from internal Rust notices")


def victoria_unavailable(page, base, password):
    def settings():
        page.goto(base + "/settings")
        page.get_by_role("tab", name="VictoriaLogs", exact=True).click()

    def save():
        accept(page, 'form[data-kind="settings"] button[type=submit]', password)
        assert "Changes saved" in page.locator("body").inner_text()

    settings()
    page.check("#f-vl_enabled")
    page.uncheck("#f-vl_send")
    page.check("#f-vl_read")
    page.fill("#f-vl_url", "http://127.0.0.1:1")
    page.fill("#f-vl_instance", "offline-test")
    save()
    # Local records exist, but failed reads must never display them.
    for log in ("login_logs", "audit", "access"):
        response = page.goto(base + "/logs?log=" + log)
        assert response.status == 503
        assert "No local logs were loaded." in page.locator("body").inner_text()
    assert page.goto(base + "/logs?log=error_counts").status == 200
    settings()
    page.uncheck("#f-vl_enabled")
    page.check("#f-vl_send")
    page.uncheck("#f-vl_read")
    page.fill("#f-vl_url", "")
    page.fill("#f-vl_instance", "")
    save()
    assert page.goto(base + "/logs?log=login_logs").status == 200
    print("PASS VictoriaLogs read failure keeps local records hidden and totals available")


def backup_confirmation(page, base, password):
    page.goto(base + "/backups")
    schedule = 'form:has(#interval)'
    confirm = page.locator('#credential-dialog')
    page.select_option("#interval", "weekly")
    page.fill("#keep", "4")
    page.click(schedule + " button")
    assert not confirm.count() and page.locator('[name=ack]:invalid').count()
    page.check(schedule + " [name=ack]")
    accept(page, schedule + " button", password)
    assert page.input_value("#interval") == "weekly" and page.input_value("#keep") == "4"

    delete = page.locator('a[href^="/backups?delete="]')
    assert delete.count() == 0
    with page.expect_navigation(wait_until="domcontentloaded"):
        page.get_by_role("button", name="Create backup").click()
    assert delete.count() == 1
    with page.expect_navigation(wait_until="domcontentloaded"):
        page.locator('a[href^="/backups?restore="]').click()
    assert "removed managers" in page.locator(".alert-danger").inner_text()
    page.check("[name=ack]")
    page.click("form[data-sealed] button.btn-danger")
    assert not confirm.count() and page.locator("[name=ack_access]:invalid").count()
    page.check("[name=ack_access]")
    page.click("form[data-sealed] button.btn-danger")
    confirm.locator("[value=cancel]").click()
    page.goto(base + "/backups")
    with page.expect_navigation(wait_until="domcontentloaded"):
        delete.click()
    page.locator('form[data-sealed] [data-key=backup_id]').wait_for(state="attached")
    page.check("[name=ack]")
    page.click("form[data-sealed] button.btn-danger")
    confirm.locator("[value=cancel]").click()
    confirm.wait_for(state="detached")
    page.goto(base + "/backups")
    assert delete.count() == 1
    with page.expect_navigation(wait_until="domcontentloaded"):
        delete.click()
    page.locator('form[data-sealed] [data-key=backup_id]').wait_for(state="attached")
    page.check("[name=ack]")
    accept(page, "form[data-sealed] button.btn-danger", password)
    assert page.url == base + "/backups" and delete.count() == 0
    assert page.locator("#interval").count()
    print("PASS backup schedule, deletion, and cancellation")


def browser_checks(page, base, endpoint, code):
    password = secrets.token_urlsafe(27)
    exposed = []
    errors = []

    def headers(response):
        if {"x-ysnp-key", "x-ysnp-deny"} & response.headers.keys():
            errors.append("private console header")

    def sent(request):
        if request.method == "POST":
            body = request.post_data or ""
            exposed.append(password in body or code in body)

    def private(request_error):
        errors.append(type(request_error).__name__)

    page.set_default_timeout(60000)
    page.set_default_navigation_timeout(90000)
    page.on("pageerror", private)
    page.on("response", headers)
    page.on("request", sent)
    # Client-supplied proxy headers must never authorize setup or console data.
    spoof = {"X-Ysnp-Key": "1" * 64, "X-Ysnp-Entry": "host", "X-Gate-Visitor": "192.0.2.17"}
    for path, status in (("/api/v1/tokens", 404), ("/monitoring/live", 403)):
        response = page.request.get(base + path, headers=spoof, max_redirects=0)
        assert response.status == status and response.body() == b""
    response = page.request.get(base + "/hosts", headers=spoof, max_redirects=0)
    assert response.status == 303 and response.headers["location"] == "/_gate/setup"
    page.goto(base + "/")
    assert page.url == base + "/_gate/setup"
    assert code not in page.content() and "docker compose" not in page.content()
    page.fill("#token", code)
    page.fill("#username", "test-admin")
    page.fill("#password", password)
    page.fill("#confirm", password)
    page.click("button[type=submit]")
    page.wait_for_url(base + "/")
    assert page.locator("#monitoring").count()
    failed_login(page.context.browser, base)
    for path in ("/hosts", "/streams", "/filters", "/lists", "/users", "/user_lists", "/certificates",
                 "/dns-providers", "/config", "/logs", "/locks", "/settings", "/updates", "/backups"):
        response = page.goto(base + path)
        assert response.status == 200 and page.locator("#navigation").count(), path
        assert code not in page.content()
        if path == "/updates":
            assert page.get_by_role("button", name="Save interval", exact=True).is_visible()
            assert page.locator("input[name=interval_hours]").input_value() == "6"
            for title in ("Application updates", "Angie OSS Update"):
                heading = page.get_by_role("heading", name=title, exact=True)
                section = page.locator("section").filter(has=heading).last
                assert heading.is_visible()
                assert section.locator(".badge.bg-danger").inner_text() == "Emergency Update"
                note = section.locator(".alert-danger").inner_text()
                assert "Back up all data" in note and "critical security vulnerability" in note
                assert "temporary" in note and "Docker host" in note and "recreate the container" in note
            print("PASS emergency update notices and Docker host instructions")
    print("PASS first administrator and authenticated navigation")
    log_views(page, base)
    service_editors(page, base)
    buffering_editor(page, base)
    request_filter_editor(page, base)
    metrics_policy(page, base, endpoint, password)
    monitor_pause(page, base, endpoint, password)
    dns_settings(page, base, password)
    country_settings(page, base, password)
    victoria_unavailable(page, base, password)
    backup_confirmation(page, base, password)
    assert exposed and not any(exposed) and not errors
    page.remove_listener("response", headers)
    page.remove_listener("pageerror", private)
    page.remove_listener("request", sent)


def main():
    if sys.argv[1:] != ["--run"] or not __debug__:
        raise SystemExit("Usage: python3 dockerbuild/test/managed.py --run")
    from playwright.sync_api import sync_playwright

    site = Site()
    site.verify()
    if site.compose("ps", "--all", "--quiet").stdout.strip():
        raise SystemExit("Refusing to reuse a test installation")
    try:
        site.compose("up", "--detach", "--no-build", "--pull", "never", "ysnp")
        token = site.ready()
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=shutil.which("chromium"),
                                         args=["--no-proxy-server", "--disable-background-networking"])
            try:
                page = browser.new_page(ignore_https_errors=True, accept_downloads=False)
                upstream_form_check(page)
                browser_checks(page, f"https://127.0.0.1:{site.admin}",
                               f"http://127.0.0.1:{site.metrics}/metrics", token)
            finally:
                browser.close()
    except Exception as error:
        # Playwright exceptions can include entered text and response bodies.
        raise SystemExit(f"Local console check failed ({type(error).__name__})") from None
    finally:
        site.compose("down", "--timeout", "30")


if __name__ == "__main__":
    main()
