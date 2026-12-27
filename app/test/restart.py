"""Disposable Linux process test. Run separately from browser.py on the same ports."""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time

from browser import BASE, PASSWORD, confirm_action, setup_sockets, setup_token, sync_playwright

REVISION = 'abc1234567' * 4


def eventually(check, timeout=16):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.1)
    raise TimeoutError("Service state did not change")


def sign_in(page):
    page.wait_for_url(BASE + '/login')
    page.fill('#username', 'admin-test')
    page.fill('#password', PASSWORD)
    page.click('button[type=submit]')
    page.wait_for_url(BASE + '/')


def request_restore(page, service):
    page.get_by_role('button', name='Create backup').click()
    page.locator('tbody a[href^="/backups?restore="]').wait_for()
    page.select_option('select[name=interval]', 'hourly')
    with page.expect_navigation():
        page.get_by_role('button', name='Save schedule').click()
    state = page.context.storage_state()
    for password in ('incorrect-test-password', PASSWORD):
        page.goto(BASE + '/backups')
        assert page.input_value('select[name=interval]') == 'hourly'
        page.get_by_role('link', name='Restore', exact=True).click()
        modal = page.locator('#record-editor:modal')
        modal.locator('#restore-password').fill(password)
        ack = modal.locator('input[name=ack]')
        assert not ack.is_checked()
        ack.check()
        with page.expect_response(lambda response: response.request.method == 'POST'
                                  and response.request.is_navigation_request()) as posted:
            modal.get_by_role('button', name='Restore and restart Docker').click()
        response = posted.value
        body = response.request.post_data or ''
        assert '_sealed=' in body and password not in body
        if password != PASSWORD:
            assert response.status == 422
            page.get_by_text('Incorrect management password. Retry in').wait_for()
            time.sleep(5.1)
            assert service.poll() is None
    page.locator('[data-restarting]').wait_for()
    assert page.url.split('?')[0] == BASE + '/backups'
    assert service.wait(timeout=12) == 0
    return state


def stage_update(app, env):
    # Use the real staging and integrity checks with an offline test revision
    # targeting the interpreter that runs this test.
    script = r'''
        files = UpdateFiles.new(Dir.pwd)
        paths = Dir.glob('**/*', File::FNM_DOTMATCH).select { |p| files.valid_path?(p) && File.file?(p) }
        source = paths.to_h { |p| [p, File.binread(p)] }
        source['.ruby-version'] = RUBY_VERSION + "\n"
        source.fetch('views/updates.erb').sub!('Before test update', 'After test update') or abort
        manifest = source.transform_values { |bytes| files.digest(bytes) }
        key = OpenSSL::PKey.generate_key('ED25519')
        abort unless UpdateSignature::KEY_PATH == File.expand_path('../test-key.pub', Dir.pwd)
        File.binwrite(UpdateSignature::KEY_PATH, key.public_to_pem)
        hashes = source.transform_values { |bytes| Digest::SHA256.hexdigest(bytes) }
        data = JSON.generate(repository: UpdateSignature::REPOSITORY, commit: ARGV.fetch(0), files: hashes)
        proof = {'manifest'=>[data].pack('m0'), 'signature'=>[key.sign(nil, data)].pack('m0')}
        files.stage(ARGV.fetch(0), manifest, proof: proof) { |path| source.fetch(path) }
    '''
    subprocess.run(['ruby', '-r./lib/update_files', '-e', script, REVISION], cwd=app, env=env, check=True)
    assert 'After test update' in (app / '.ysnp-next/views/updates.erb').read_text()
    assert 'Before test update' in (app / 'views/updates.erb').read_text()


def exercise(folder):
    # Keep test-only code and process output outside the restored volume.
    app = folder / 'app'
    shutil.copytree(Path(__file__).resolve().parents[1], app,
                    ignore=shutil.ignore_patterns('gems', '.ysnp-*', '.bundle', '__pycache__', 'portal_templates.rb'))
    # Redirect only the disposable copy's trust anchor to a test key outside the update.
    verifier = app / 'lib/update_signature.rb'
    anchor = "'/etc/ysnp-update-signing.pub'"
    assert verifier.read_text().count(anchor) == 1
    verifier.write_text(verifier.read_text().replace(anchor, "File.expand_path('../../test-key.pub', __dir__)"))
    with (app / 'views/updates.erb').open('a') as view:
        view.write('\n<p data-test-build>Before test update</p>\n')
    data = folder / 'data'
    data.mkdir()
    # Enable the Docker-only controls in the disposable service process.
    # No changes to authentication, CSRF, Angie, signals or the restart paths.
    shim = folder / 'controls.rb'
    shim.write_text('module Maintenance; def self.enabled? = !!@supervised; end\n')
    env = dict(os.environ, DATA=str(data), YSNP_DISABLE_GEM_UPDATE='1',
               YSNP_DISABLE_UPDATE_CHECK='1', NRG_STATUS_PORT='18889', NRG_PUMA_PORT='18888',
               NRG_PUBLIC_PORT='18887', NRG_CHECK_PORT='18886',
               NRG_ADMIN_PORT='18444', NRG_METRICS_PORT='18092', NRG_HTTP_PORT='18090', NRG_HTTPS_PORT='18091',
               NRG_IPV6='0', RUBYOPT=f"-r{shim}")
    if env.get("YSNP_CONTAINER"):
        env.pop("NRG_PUBLIC_PORT")
        env.pop("NRG_CHECK_PORT")
    env['BUNDLE_GEMFILE'] = str(Path(env.get('BUNDLE_GEMFILE', app / 'Gemfile')).resolve())
    path = folder / 'service.log'
    master = data / 'nginx-run/nginx.pid'
    marker = data / 'run/certificate-check'

    def pid():
        return int(master.read_text().strip()) if master.exists() and master.stat().st_size else None

    def portal():
        for proc in Path('/proc').glob('[0-9]*'):
            try:
                if b'/bin/portal' not in (proc / 'cmdline').read_bytes():
                    continue
                parent = int((proc / 'stat').read_text().split(') ')[1].split()[1])
                if int(Path(f'/proc/{parent}/stat').read_text().split(') ')[1].split()[1]) == service.pid:
                    return proc.name
            except (OSError, ValueError):
                continue

    state = None
    for boot in [1, 2, 3, 4]:
        boot_env = env.copy()
        listener, client = setup_sockets(boot_env, app)
        with path.open('wb') as out:
            service = subprocess.Popen(['/bin/sh', 'bin/supervise', 'ruby'], cwd=app, env=boot_env, stdin=listener,
                                       stdout=out, stderr=out, start_new_session=True)
        try:
            def ready(count=1):
                assert service.poll() is None, "Service exited"
                return path.read_text().count('Ruby: management and isolated portal started') >= count

            eventually(ready)
            if boot == 1:
                assert 'starting saved configuration' not in path.read_text()
                eventually(marker.is_file)
                scheduled = marker.stat().st_mtime_ns
                continue
            if boot == 4:
                # Never bring up pre-restore proxy rules during recovery.
                assert 'starting saved configuration' not in path.read_text()
                assert not (data / '.ysnp-restore').exists()
            else:
                assert path.read_text().index('starting saved configuration') < path.read_text().index('Ruby: management')
            with sync_playwright() as runtime:
                browser = runtime.chromium.launch(executable_path=shutil.which("chromium"))
                page = browser.new_page(ignore_https_errors=True, storage_state=state)
                page.set_default_timeout(10000)
                if boot >= 3:
                    # Reuse the pre-restore session on boot four and require a fresh sign-in.
                    page.goto(BASE + '/backups')
                    sign_in(page)
                    page.goto(BASE + '/backups')
                    if boot == 3:
                        state = request_restore(page, service)
                        assert not master.exists()
                    else:
                        assert page.input_value('select[name=interval]') == 'off'
                        # The original snapshot and the automatic safety copy both survive.
                        rows = page.locator('tbody tr')
                        assert rows.count() == 2 and rows.filter(has_text='Manual').count() == 2
                        assert rows.filter(has_text='.zip').count() == 2
                    browser.close()
                    continue
                token = setup_token(boot_env, client, path, app)
                page.goto(BASE + '/')
                page.fill('#token', token)
                page.fill('#username', 'admin-test')
                page.fill('#password', PASSWORD)
                page.fill('#confirm', PASSWORD)
                page.click('button[type=submit]')
                page.wait_for_url(BASE + '/')

                def request(action):
                    page.goto(BASE + '/updates')
                    if action == 'restart_ruby':
                        assert page.locator('[data-test-build]').inner_text() == 'Before test update'
                        assert page.request.get(BASE + '/updates/status').json()['required'] == ['ruby']
                        assert page.locator('[data-restart-required] button').all_inner_texts() == ['Restart Ruby']
                    page.click(f'button[value="{action}"]')
                    page.click('#action-dialog [value=accept]')
                    confirm_action(page)
                    page.locator('[data-restarting]').wait_for()

                old_master, old_portal = pid(), portal()
                assert old_master and old_portal
                # A renderer crash must not terminate management, Angie or this session.
                os.kill(int(old_portal), signal.SIGKILL)
                eventually(lambda: portal() and portal() != old_portal)
                eventually(lambda: 'Ruby-Public restarted.' in path.read_text())
                old_portal = portal()
                assert pid() == old_master and ready()
                assert page.request.get(BASE + '/updates/status', max_redirects=0).status == 200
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
                stage_update(app, env)
                request('restart_ruby')
                eventually(lambda: ready(2))
                assert not (app / '.ysnp-next').exists()
                assert json.loads((app / '.ysnp-installed').read_text())['sha'] == REVISION
                assert workers() == old_workers, 'Unexpected Angie reload on Ruby restart'
                assert pid() == new_master and portal() and portal() != old_portal
                with (data / '.offline.lock').open() as lock:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        raise AssertionError('Data lock lost')
                    except BlockingIOError:
                        pass
                page.goto(BASE + '/updates')
                sign_in(page)
                page.goto(BASE + '/updates')
                assert page.locator('[data-test-build]').inner_text() == 'After test update'
                assert page.locator('.sidebar-versions dd').first.inner_text() == REVISION[:12]
                assert not page.locator('[data-restart-required]').count()
                assert pid() == new_master and workers() == old_workers
                # Boot two and Restart Ruby both reuse the original hourly deadline.
                assert marker.stat().st_mtime_ns == scheduled
                assert 'Scheduled certificate check' not in path.read_text()
                request('restart')
                assert service.wait(timeout=12) == 0
                assert not master.exists()
                browser.close()
        except Exception:
            print(re.sub(r'[A-Za-z0-9_-]{43,}', '[omitted]', path.read_text())[-1800:])
            raise
        finally:
            if client:
                client.close()
                listener.close()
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
    print('PASS saved configuration, Angie replacement, Ruby-only application update, session and lock isolation, Docker exit and restore')
