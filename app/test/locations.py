"""Render the real host editor with synthetic records, then test in Chromium.
Run python test/locations.py from the app directory after installing the assets.
All browser requests are served in memory. No listeners or live data required.
"""
import json
from pathlib import Path
import shutil
import subprocess

from playwright.sync_api import sync_playwright


def rendered():
    return subprocess.check_output(["bundle", "exec", "ruby", "-r./lib/app", "-rtmpdir"], text=True, input=r"""
Dir.mktmpdir do |dir|
  Store.setup(dir)
  Access.setup
  addresses = Store.save('lists', 'name'=>'LAN', 'type'=>'network', 'enabled'=>true)
  users = Store.save('user_lists', 'name'=>'Staff', 'type'=>'local', 'enabled'=>true)
  location = {'path'=>'/files/', 'scheme'=>'https', 'port'=>'8443', 'target'=>'storage/files/',
              'advanced'=>'# </textarea><script>alert("unsafe")</script>',
              'extra'=>{'metadata'=>[15,'keep']}, 'npm_access_list_id'=>5,
              'access'=>{'login'=>'basic','allow_ids'=>[addresses['id']],
                         'api_acl_id'=>777,'user_list_ids'=>[users['id']]}}
  app = App.new
  app.instance_variable_set(:@ip, '::1')
  app.instance_variable_set(:@user, {'enabled'=>true,'id'=>31,'admin'=>true,'username'=>'Admin'})
  app.instance_variable_set(:@path, '/hosts/new')
  app.instance_variable_set(:@params, {})
  app.instance_variable_set(:@kind, 'hosts')
  app.instance_variable_set(:@record, {'enabled'=>true,'type'=>'proxy','locations'=>[location]})
  puts app.render('editor','Add host')[2].first
end
""")


def exercise():
    content = rendered()
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page()
        page.set_default_timeout(3000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))

        def serve(route):
            url = route.request.url
            if url == "https://console.test/hosts/new":
                route.fulfill(content_type="text/html", body=content)
            elif url.startswith("https://console.test/_gate/"):
                asset = Path("public") / url.split("/")[-1]
                route.fulfill(path=asset)
            else:
                route.abort()

        page.route("**/*", serve)
        page.goto("https://console.test/hosts/new")
        # A Basic-protected location already requires host HTTPS.
        page.select_option("#f-scheme", "https")
        version = page.locator("#f-upstream_http_version")
        version.select_option("2")
        page.get_by_role("tab", name="Access", exact=True).click()
        default = page.locator("#f-default_rule")
        conflict = page.locator("#f-conflict")
        cloudflare = page.get_by_role("checkbox", name="Require Cloudflare connection")
        assert cloudflare.bounding_box()["y"] < default.bounding_box()["y"]
        assert "CF-Connecting-IP" in page.locator("#cloudflare-rule-hint").inner_text()
        assert default.get_by_role("radio", name="Allow", exact=True).is_checked()
        assert conflict.get_by_role("radio", name="Deny wins", exact=True).is_checked()
        page.select_option("#f-logic", "or")
        assert page.locator("#or-warning").is_visible()
        default.get_by_role("radio", name="Deny", exact=True).check()
        assert page.locator("#or-warning").is_hidden()
        for theme in ["light", "dark"]:
            page.evaluate("theme => document.documentElement.setAttribute('data-bs-theme',theme)", theme)
            for effect, channel in [("allow", 1), ("deny", 0)]:
                panel = page.locator(f"#f-{effect}_ids + .choices")
                panel.get_by_role("checkbox", name="LAN").check()
                ink = default.locator(f".rule-caption.rule-{effect}")
                assert ink.evaluate("el => Number(getComputedStyle(el).fontWeight) >= 700")
                for target, attribute in [(ink, "color"), (panel, "borderLeftColor")]:
                    colors = target.evaluate("(el, key) => getComputedStyle(el)[key].slice(4,-1).split(',').map(Number)", attribute)
                    assert colors[channel] == max(colors) and colors[0] != colors[1]
        page.locator("button[data-bs-toggle=tab]").filter(has_text="Advanced").click()
        raw = page.locator("#f-locations")
        initial = json.loads(raw.input_value())
        assert len(initial) == 1 and initial[0]["advanced"].startswith("# </textarea>")
        assert not page.locator('#custom-locations script').count()
        page.locator(".loc-item summary").first.click()
        page.locator("[data-loc=target]").fill("archive/new/")
        expected = initial[0]
        expected["target"] = "archive/new/"
        assert json.loads(raw.input_value()) == [expected]
        page.locator("[data-policy=logic]").select_option("or")
        assert "api_acl_id" not in json.loads(raw.input_value())[0]["access"]
        assert page.locator(".loc-public").is_visible()
        page.locator("[data-policy=default_rule][value=deny]").check()
        page.locator("[data-policy=conflict][value=allow]").check()
        assert page.locator(".loc-public").is_hidden()
        policy = json.loads(raw.input_value())[0]["access"]
        assert policy["default_rule"] == "deny" and policy["conflict"] == "allow"
        page.locator("#location-add").click()
        assert version.is_disabled() and version.input_value() == "1.1"
        assert page.is_checked("[name=http2]") and page.is_checked("[name=http3]")
        other = page.locator(".loc-item").nth(1)
        other.locator("[data-loc=path]").fill("/api/")
        other.locator("[data-loc=scheme]").select_option("https")
        assert version.is_enabled() and version.input_value() == "1.1"
        other.locator("[data-loc=target]").fill("api/v2/")
        other.locator("[data-loc=port]").fill("443")
        other.locator("[data-loc=mode]").select_option("basic")
        assert other.locator("[data-policy=default_rule][value=allow]").is_checked()
        assert page.locator(".loc-item").first.locator("[data-policy=default_rule][value=deny]").is_checked()
        assert default.locator("input[value=deny]").is_checked()
        page.get_by_role("button", name="Save changes").click()
        assert "user list" in page.locator("#location-issue").inner_text()
        other.locator("[data-policy=user_list_ids] + .choices").get_by_role("checkbox", name="Staff").check()
        other.locator("[data-policy=forward_auth]").check()
        stored = json.loads(raw.input_value())
        assert stored[1]["access"]["forward_auth"]
        assert stored[1]["port"] == 443
        assert stored[1]["access"]["user_list_ids"] == expected["access"]["user_list_ids"]
        page.locator('[data-mode=json]').click()
        raw.fill("bad input")
        page.locator('[data-mode=visual]').click()
        assert raw.input_value() == "bad input" and raw.is_visible()
        page.get_by_role("button", name="Save changes").click()
        assert "Invalid JSON" in page.locator("#location-issue").inner_text()
        stored[0]["access"]["unsupported"] = True
        raw.fill(json.dumps(stored))
        page.locator('[data-mode=visual]').click()
        assert raw.is_visible() and json.loads(raw.input_value()) == stored
        del stored[0]["access"]["unsupported"]
        raw.fill(json.dumps(stored))
        page.locator('[data-mode=visual]').click()
        page.locator(".loc-item summary").first.click()
        page.locator("[data-loc=mode]").first.select_option("inherit")
        page.click("#action-dialog [value=accept]")
        page.wait_for_function("!('access' in JSON.parse(document.querySelector('#f-locations').value)[0])")
        hydrated = json.loads(raw.input_value())[0]
        assert "access" not in hydrated and "npm_access_list_id" not in hydrated
        assert hydrated["extra"] == expected["extra"]
        page.locator("[data-location-remove]").first.click()
        page.click("#action-dialog [value=accept]")
        page.locator(".loc-item").nth(1).wait_for(state="detached")
        assert json.loads(raw.input_value()) == [stored[1]]
        page.locator(".loc-item summary").first.click()
        for width in [390, 1280]:
            page.set_viewport_size({"width":width, "height":920})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert not errors, errors
        print("PASS location fields, JSON round-trip, ACL handling, validation and narrow viewport")
        browser.close()


if __name__ == "__main__":
    exercise()
