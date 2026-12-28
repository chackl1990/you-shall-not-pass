"""Local HTTPS virtual host with a private certificate and an empty default site."""
import base64
import hashlib
import http.server
import http.client
import os
from pathlib import Path
import shutil
import ssl
import socket
import subprocess
import tempfile
import threading
import browser as harness
from playwright.sync_api import sync_playwright


class Backend(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "6")
        self.end_headers()

    def do_GET(self):
        if self.headers.get("Upgrade", "").lower() == "websocket" and self.path.startswith("/socket"):
            assert self.path in ("/socket", "/socket?channel=1") and self.request_version == "HTTP/1.1"
            assert self.headers["Connection"].lower() == "upgrade"
            key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            accept = base64.b64encode(hashlib.sha1(key.encode(), usedforsecurity=False).digest()).decode()
            self.protocol_version = "HTTP/1.1"
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.connection.settimeout(4)
            if self.path == "/socket":
                self.close_connection = True
                return
            assert self.rfile.read(2) == bytes([0x89, 0x82])
            mask = self.rfile.read(4)
            data = self.rfile.read(2)
            payload = bytes(byte ^ mask[i] for i, byte in enumerate(data))
            self.wfile.write(bytes([0x8a, 2]) + payload)
            self.close_connection = True
            return
        body = b"Camera" if self.headers["Host"] == "camera.internal" else b""
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def smoke(token):
    with tempfile.TemporaryDirectory() as root, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Backend) as server, sync_playwright() as runtime:
        def issue(label, issuer=None, ca=True):
            base = Path(root) / label
            key, cert, csr, ext = (Path(str(base) + suffix) for suffix in (".key", ".crt", ".csr", ".ext"))
            subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=" + label], check=True)
            ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" if ca else
                           "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:camera.internal\n")
            signer = ["-CA", issuer[1], "-CAkey", issuer[0]] if issuer else ["-signkey", key]
            subprocess.run(["openssl", "x509", "-req", "-in", csr, "-extfile", ext, "-out", cert, *signer], check=True)
            return key, cert
        authority = issue("Example Root")
        intermediate = issue("Camera Issuing CA", authority)
        key, cert = issue("camera.internal", intermediate, ca=False)
        cert.write_text(cert.read_text() + intermediate[1].read_text() + authority[1].read_text())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page(ignore_https_errors=True, viewport={"width":1440, "height":1400})
        page.set_default_timeout(10000)
        page.goto(harness.BASE + "/")
        for field, value in [("token", token), ("username", "administrator"), ("password", harness.PASSWORD), ("confirm", harness.PASSWORD)]:
            page.fill("#" + field, value)
        page.click("button[type=submit]")
        page.wait_for_url(harness.BASE + "/")
        page.goto(harness.BASE + "/hosts/new")
        page.fill("#f-name", "Camera recorder")
        page.fill("#f-domains", "video.example.org")
        page.select_option("#f-scheme", "https")
        page.fill("#f-target", "127.0.0.1")
        page.fill("#f-port", str(server.server_port))

        def probe(name, expected):
            page.click("#test-upstream")
            page.wait_for_selector("#test-upstream:enabled")
            result = page.inner_text("#probe-result")
            assert expected in result, result
            if os.getenv("YSNP_SECURITY_SCREENSHOTS"):
                page.locator("#probe-result").evaluate("el => el.scrollIntoView({block: 'end'})")
                page.mouse.move(8, 8)
                page.wait_for_timeout(300)
                page.screenshot(path=str(Path(os.environ["YSNP_SECURITY_SCREENSHOTS"]) / name), animations="disabled")
            return result

        assert page.is_checked("[name=websockets]")
        if os.getenv("YSNP_SECURITY_SCREENSHOTS"):
            page.screenshot(path=str(Path(os.environ["YSNP_SECURITY_SCREENSHOTS"]) / "upstream-general.png"))
        assert "name mismatch" in probe("upstream-certificate.png", "certificate untrusted")
        assert "Not confirmed" in page.inner_text('[data-protocol="1.1"]')
        page.uncheck("[name=upstream_verify][type=checkbox]")
        page.check("#upstream-risk input")
        assert "HTTP 200" in probe("upstream-empty.png", "Empty body")
        assert "Not confirmed" in page.inner_text('[data-protocol="ws"]')
        page.fill("#probe-ws-path", "/socket")
        page.fill("#f-upstream_host", "camera.internal")
        page.fill("#f-upstream_tls_name", "camera.internal")
        page.check("[name=upstream_verify][type=checkbox]")
        probe("upstream-chain.png", "Root CA")
        ca_field = page.locator("#f-upstream_ca_pem")
        assert ca_field.input_value() == ""
        assert page.locator("#probe-result input").count() == 2
        page.get_by_label("Select Root CA").check()
        add = page.locator("#probe-result button")
        add.click()
        page.click("#action-dialog [value=cancel]")
        assert ca_field.input_value() == ""
        add.click()
        page.click("#action-dialog [value=accept]")
        page.get_by_text("CA bundle updated", exact=False).wait_for()
        assert ca_field.input_value().strip() == authority[1].read_text().strip()
        result = probe("upstream-verified.png", "HTTP 200")
        assert "Confirmed" in page.inner_text('[data-protocol="ws"]'), result
        assert "Confirmed" in page.inner_text('[data-protocol="1.1"]'), result
        assert "Not confirmed" in page.inner_text('[data-protocol="2"]'), result
        assert "Not confirmed" in page.inner_text('[data-protocol="3"]'), result
        assert "Selected: HTTP/1.1" in result
        assert "Already in private CA bundle" in result
        assert "Empty body" not in result and "untrusted" not in result
        page.locator("form.resource-editor button[type=submit]").click()
        harness.confirm_action(page)
        page.wait_for_url(harness.BASE + "/hosts?saved=1")
        # Verify the generated configuration against a live Angie worker.
        client = http.client.HTTPConnection('video.example.org', 18091, timeout=4)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # Disposable frontend, not the verified backend.
        client.sock = context.wrap_socket(socket.create_connection(('127.0.0.1', 18091), timeout=4),
                                          server_hostname='video.example.org')
        client.request('GET', '/', headers={'Host': 'video.example.org'})
        response = client.getresponse()
        assert response.status == 200 and response.read() == b'Camera', response.status
        client.close()
        page.goto(harness.BASE + "/hosts/new")
        page.fill("#f-name", "Private QUIC service")
        page.fill("#f-domains", "quic.example.org")
        page.select_option("#f-scheme", "https")
        page.fill("#f-target", "127.0.0.1")
        page.fill("#f-port", str(server.server_port))
        page.select_option("#f-upstream_http_version", "3")
        toggle = page.locator("[name=websockets]")
        assert toggle.is_enabled() and toggle.is_checked()
        toggle.uncheck()
        page.select_option("#f-upstream_http_version", "2")
        assert not toggle.is_checked()
        toggle.check()
        page.select_option("#f-upstream_http_version", "3")
        assert toggle.is_checked()
        if os.getenv("YSNP_SECURITY_SCREENSHOTS"):
            out = Path(os.environ["YSNP_SECURITY_SCREENSHOTS"])
            toggle.evaluate("el => el.scrollIntoView({block: 'center'})")
            page.mouse.move(8, 8)
            page.wait_for_timeout(300)
            page.screenshot(path=str(out / "websocket-upstream.png"), animations="disabled")
            page.get_by_role("tab", name="SSL/TLS", exact=True).click()
            page.wait_for_timeout(300)
            page.screenshot(path=str(out / "websocket-client.png"), animations="disabled")
            page.get_by_role("tab", name="General", exact=True).click()
        page.uncheck("[name=upstream_verify][type=checkbox]")
        assert page.input_value("#f-upstream_tls_name") == page.input_value("#f-upstream_ca_pem") == ""
        assert not page.locator("#upstream-risk input").evaluate("el => el.checkValidity()")
        page.check("#upstream-risk input")
        page.locator("form.resource-editor button[type=submit]").click()
        harness.confirm_action(page)
        page.wait_for_url(harness.BASE + "/hosts?saved=1")
        # Exercise the actual bidirectional tunnel through the QUIC host.
        with context.wrap_socket(socket.create_connection(('127.0.0.1', 18091), timeout=5),
                                 server_hostname="quic.example.org") as ws:
            key = base64.b64encode(os.urandom(16)).decode()
            ws.sendall(("GET /socket?channel=1 HTTP/1.1\r\nHost: quic.example.org\r\n"
                        "Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"
                        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            with ws.makefile("rb") as stream:
                status = stream.readline()
                assert status.startswith(b"HTTP/1.1 101 "), status
                headers = http.client.parse_headers(stream)
                assert headers["Upgrade"].lower() == "websocket"
                mask = os.urandom(4)
                ws.sendall(bytes([0x89, 0x82]) + mask + bytes([mask[0] ^ 65, mask[1] ^ 66]))
                assert stream.read(4) == bytes([0x8a, 2]) + b"AB"
        print("PASS WebSocket 101 and masked ping/pong on an HTTP/3 host")
        print("PASS HTTP/3 configuration with accepted risk, blank name and blank CA")
        # Test all transports on the already running disposable public listener.
        # The form is never saved, so this cannot create a proxy loop.
        page.goto(harness.BASE + "/hosts/new")
        page.fill("#f-name", "Protocol detection")
        page.fill("#f-domains", "video.example.org")
        page.select_option("#f-scheme", "https")
        page.fill("#f-target", "127.0.0.1")
        page.fill("#f-port", "18091")
        page.fill("#f-upstream_tls_name", "video.example.org")
        page.fill("#probe-ws-path", "/socket")
        page.uncheck("[name=upstream_verify][type=checkbox]")
        page.check("#upstream-risk input")
        result = probe("upstream-protocols.png", "Selected: HTTP/3")
        assert page.input_value("#f-upstream_http_version") == "3", result
        for key in ("1.1", "2", "3", "ws"):
            assert "Confirmed" in page.inner_text(f'[data-protocol="{key}"]'), result
        page.select_option("#f-upstream_http_version", "2")
        page.click("#test-upstream")
        page.wait_for_selector("#test-upstream:enabled")
        assert "Recommended: HTTP/3" in page.inner_text("#probe-result")
        assert page.input_value("#f-upstream_http_version") == "2"
        print("PASS four separate protocol checks, automatic selection and manual override")
        browser.close()
        server.shutdown()
        print("PASS upstream certificate rejection, explicit exception, empty site, trusted Host override and save")


if __name__ == "__main__":
    harness.smoke = smoke
    harness.run()
