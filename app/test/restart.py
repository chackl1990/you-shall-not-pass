"""Disposable Linux process test. Run separately from browser.py on the same ports."""
import fcntl
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time

from browser import BASE, PASSWORD, sync_playwright


def eventually(check, timeout=16):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.1)
    raise TimeoutError("Service state did not change")


def exercise(data):
    # Enable the Docker-only controls in the disposable service process.
    # No changes to authentication, CSRF, NGINX, signals or the restart paths.
    shim = data / 'controls.rb'
    shim.write_text('module Maintenance; def self.enabled? = !!@supervised; end\n')
    env = dict(os.environ, DATA=str(data), YSNP_DISABLE_GEM_UPDATE='1',
               YSNP_DISABLE_UPDATE_CHECK='1', NRG_STATUS_PORT='18889', NRG_PUMA_PORT='18888',
               NRG_ADMIN_PORT='18444', NRG_HTTP_PORT='18090', NRG_HTTPS_PORT='18091',
               NRG_IPV6='0', RUBYOPT=f"-r{shim}")
    path = data / 'service.log'
    master = data / 'nginx/nginx.pid'

    def pid():
        return int(master.read_text().strip()) if master.exists() and master.stat().st_size else None

    def portal():
        for proc in Path('/proc').glob('[0-9]*'):
            try:
                if int((proc / 'stat').read_text().split(') ')[1].split()[1]) == service.pid and \
                        b'/bin/portal' in (proc / 'cmdline').read_bytes():
                    return proc.name
            except (OSError, ValueError):
                continue

    for boot in [1, 2]:
        with path.open('wb') as out:
            service = subprocess.Popen(['ruby', 'bin/boot'], env=env, stdout=out, stderr=out, start_new_session=True)
        try:
            def ready(count=1):
                assert service.poll() is None, "Service exited"
                return path.read_text().count('Ruby: management and isolated portal started') >= count

            eventually(ready)
            if boot == 1:
                assert 'starting saved configuration' not in path.read_text()
                continue
            assert path.read_text().index('starting saved configuration') < path.read_text().index('Ruby: management')
            token = re.search(r'One-time setup token: (\S+)', path.read_text())[1]
            with sync_playwright() as runtime:
                browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
                page = browser.new_page(ignore_https_errors=True)
                page.set_default_timeout(10000)
                page.goto(BASE + '/')
                page.fill('#token', token)
                page.fill('#username', 'admin-test')
                page.fill('#password', PASSWORD)
                page.fill('#confirm', PASSWORD)
                page.click('button[type=submit]')
                page.wait_for_url(BASE + '/')

                def request(action):
                    page.goto(BASE + '/updates')
                    page.click(f'button[value="{action}"]')
                    page.click('#action-dialog [value=accept]')
                    page.locator('[data-restarting]').wait_for()

                old_master, old_portal = pid(), portal()
                assert old_master and old_portal
                request('restart_nginx')
                eventually(lambda: pid() and pid() != old_master)
                new_master = pid()
                assert portal() == old_portal and ready()
                page.locator('[data-restarting]').wait_for(state='detached')
                assert page.url.endswith('/updates')
                assert page.request.get(BASE + '/updates/status').status == 200
                def workers():
                    found = []
                    for entry in Path('/proc').glob('[0-9]*/stat'):
                        try:
                            if int(entry.read_text().split(') ')[1].split()[1]) == new_master:
                                found.append(entry.parent.name)
                        except (OSError, ValueError):
                            continue
                    return sorted(found)

                old_workers = workers()
                assert old_workers
                request('restart_ruby')
                eventually(lambda: ready(2))
                assert workers() == old_workers, 'Unexpected NGINX reload on Ruby restart'
                assert pid() == new_master and portal() and portal() != old_portal
                with (data / '.offline.lock').open() as lock:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        raise AssertionError('Data lock lost')
                    except BlockingIOError:
                        pass
                page.goto(BASE + '/updates')
                page.wait_for_url(BASE + '/_gate/login')
                page.fill('#username', 'admin-test')
                page.fill('#password', PASSWORD)
                page.click('button[type=submit]')
                page.wait_for_url(BASE + '/')
                request('restart')
                assert service.wait(timeout=12) == 0
                assert not master.exists()
                browser.close()
        except Exception:
            print(re.sub(r'One-time setup token: \S+', 'Token omitted', path.read_text())[-1800:])
            raise
        finally:
            if service.poll() is None:
                service.terminate()
                service.wait(timeout=12)
            try:
                os.killpg(service.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        exercise(Path(folder))
    print('PASS saved configuration, NGINX replacement, Ruby exec, session and lock isolation, Docker exit')
