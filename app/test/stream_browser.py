"""Full loopback test: GUI+TOTP with OTP exemption, relay and tab departure."""
import socket
import time

import browser as harness
from browser import BASE, PASSWORD, shutil, sync_playwright


def smoke(token):
    with socket.socket() as upstream, socket.socket() as reserve, sync_playwright() as runtime:
        upstream.bind(("127.0.0.1", 0))
        upstream.listen()
        upstream.settimeout(4)
        reserve.bind(("127.0.0.1", 0))
        incoming = reserve.getsockname()
        reserve.close()
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.set_default_timeout(5000)
        page.goto(BASE + "/")
        page.fill("#token", token)
        page.fill("#username", "manager")
        page.fill("#password", PASSWORD)
        page.fill("#confirm", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")

        page.goto(BASE + "/user_lists/new")
        page.fill("#f-name","Streaming")
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.get_by_text("Add member").click()
        page.fill("#f-username","listener")
        page.fill("#f-password",PASSWORD)
        page.fill("#f-confirm",PASSWORD)
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.get_by_text("listener", exact=True).wait_for()

        page.goto(BASE + "/lists/new")
        page.fill("#list-editor [name=name]","Home")
        page.fill("#entries","127.0.0.1")
        page.click("#add-entries")
        page.wait_for_selector("#selected-entries button")
        page.locator("#list-editor button[type=submit]").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/lists?saved=1")

        page.goto(BASE + "/streams/new")
        page.fill("#f-name","Private stream")
        page.fill("#f-target","127.0.0.1")
        page.fill("#f-incoming_port",str(incoming[1]))
        page.fill("#f-port",str(upstream.getsockname()[1]))
        page.fill("#f-auth_domain","localhost")
        assert page.locator("#f-connection_mode").input_value() == "restricted"
        page.fill("#f-timeout","10")
        page.get_by_role("tab", name="Login").click()
        page.select_option("#f-login","gui_totp")
        page.locator("#f-user_list_ids + .choices").get_by_role("checkbox", name="Streaming", exact=True).check()
        page.locator("#f-otp_bypass_ids + .choices").get_by_role("checkbox", name="Home", exact=True).check()
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.wait_for_url(BASE + "/streams?saved=1")
        portal = context.new_page()
        portal.set_default_timeout(5000)
        portal.goto("https://localhost:18091/_gate/stream")
        portal.locator("#username").wait_for()
        assert "Private stream" not in portal.content()
        portal.fill("#username","listener")
        portal.fill("#password",PASSWORD)
        portal.click("button[type=submit]")
        portal.get_by_text("Stream access active").wait_for()
        assert 'public IP' in portal.locator('body').inner_text()
        time.sleep(0.8)
        with socket.create_connection(incoming,timeout=4) as client:
            target, _ = upstream.accept()
            with target:
                target.settimeout(4)
                client.sendall(b"hello")
                assert target.recv(5) == b"hello"
                portal.locator("#connections").get_by_text(str(client.getsockname()[1]), exact=True).wait_for()
                assert "TCP: " in portal.locator("#windows").inner_text()
                assert "Restricted access" in portal.locator("body").inner_text()
                with portal.expect_response(lambda r: "/_gate/stream" in r.url and "action=renew" in (r.request.post_data or "")) as renewed:
                    portal.get_by_role("button", name="Allow new connections for 60 seconds").click()
                assert renewed.value.ok and renewed.value.json()["windows"]["tcp"] == 60
                client.sendall(b"still open")
                assert target.recv(10) == b"still open"
                portal.close(run_before_unload=True)
                page.wait_for_timeout(900)
                assert target.recv(1) == b"", "upstream was not disconnected"
                assert client.recv(1) == b"", "client was not disconnected"
        print("PASS IP-specific OTP exemption, password required, browser grant, TCP transfer, tab close and active disconnect")
        # Even if the only factor is waived, a protected port needs an open tab.
        page.goto(BASE + "/streams")
        page.locator("tr[data-edit] .record-id").first.click()
        page.get_by_role("tab", name="Login").click()
        page.select_option("#f-login", "totp")
        page.fill("#f-new_key", "Test key")
        page.get_by_role("button", name="Save changes").click()
        harness.confirm_action(page)
        page.get_by_text("Back to service").wait_for()
        viewer = context.new_page()
        viewer.set_default_timeout(5000)
        viewer.goto("https://localhost:18091/_gate/stream")
        assert "Private stream" not in viewer.content()
        viewer.get_by_role("button", name="Continue").click()
        viewer.get_by_text("Stream access active").wait_for()
        # The relay replaces the old listener on its next configuration review.
        time.sleep(0.8)
        with socket.create_connection(incoming, timeout=4) as client:
            target, _ = upstream.accept()
            with target:
                target.settimeout(4)
                client.sendall(b"ok")
                assert target.recv(2) == b"ok"
                viewer.close(run_before_unload=True)
                assert target.recv(1) == b""
                assert client.recv(1) == b""
        print("PASS TOTP-only network exception, explicit tab confirmation and disconnect")
        browser.close()


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()
