"""Run inside the webapp image with writable DB and runtime tmpfs; no secrets logged."""
import base64
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request


def main():
    environment = dict(os.environ)
    environment.pop('IANITORES_DATA_KEY_FILE', None)
    environment['IANITORES_MAIN_SECRET'] = base64.urlsafe_b64encode(os.urandom(32)).decode()
    environment['IANITORES_DAEMON_DELIVERY'] = '0'
    environment['IANITORES_DB_DRIVER'] = 'sqlite'
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / 'database.sqlite3'
        environment['IANITORES_SQLITE_PATH'] = str(database)
        runtime = Path('/run/ianitores/credentials')

        def vault():
            with sqlite3.connect(database) as connection:
                return connection.execute('SELECT identity, wrapped_key, encrypted_credentials FROM control_installation').fetchone()

        def boot():
            successful = False
            process = subprocess.Popen(['ianitores-webapp', 'serve'], env=environment,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise AssertionError('Bootstrap/Apache exited before readiness: ' + process.stderr.read().decode())
                    try:
                        with urllib.request.urlopen('http://127.0.0.1:8080/health/', timeout=1) as response:
                            if response.status == 200:
                                break
                    except Exception:
                        time.sleep(.1)
                else:
                    raise AssertionError('Apache bootstrap timeout')
                context = ssl.create_default_context(cafile=str(runtime / 'browser-ca.crt'))
                with urllib.request.urlopen('https://localhost:8443/login/', context=context, timeout=3) as response:
                    assert response.status == 200
                assert (runtime / 'data.key').stat().st_mode & 0o777 == 0o600
                # The certificate worker must keep running independently of the
                # daemon-delivery flag, beyond the one-shot bootstrap check.
                with sqlite3.connect(database) as connection:
                    connection.execute("UPDATE control_credentialrenewal SET last_checked=NULL, next_check='2000-01-01 00:00:00'")
                for _ in range(100):
                    with sqlite3.connect(database) as connection:
                        checked = connection.execute('SELECT COUNT(*) FROM control_credentialrenewal WHERE last_checked IS NOT NULL').fetchone()[0]
                    if checked >= 5:
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError('Certificate scheduler did not run with daemon delivery disabled')
                successful = True
                return {name: (runtime / name).read_bytes() for name in ('data.key', 'browser.crt', 'controller.crt')}
            finally:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=35)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                process.stderr.close()
                if successful:
                    assert process.returncode == 0, 'Unclean shutdown'

        first = boot()
        stored = vault()
        shutil.rmtree(runtime)  # Simulate lost tmpfs between container boots.
        assert boot() == first
        assert vault() == stored
        changed_host = dict(environment, IANITORES_PUBLIC_URL='https://changed.example:8443')
        result = subprocess.run(['ianitores-webapp', 'serve'], env=changed_host,
                                capture_output=True, timeout=15)
        assert result.returncode != 0
        assert vault() == stored
        for invalid in (None, base64.urlsafe_b64encode(os.urandom(32)).decode(), 'invalid'):
            rejected = dict(environment)
            if invalid is None:
                rejected.pop('IANITORES_MAIN_SECRET')
            else:
                rejected['IANITORES_MAIN_SECRET'] = invalid
            result = subprocess.run(['ianitores-webapp', 'serve'], env=rejected,
                                    capture_output=True, timeout=15)
            assert result.returncode != 0
            assert vault() == stored
        assert list(Path(directory).iterdir()) == [database]
        assert b'PRIVATE KEY' not in stored[2]
        concurrent = dict(environment)
        concurrent['IANITORES_SQLITE_PATH'] = str(Path(directory) / 'concurrent.sqlite3')
        children = [subprocess.Popen([sys.executable, '-m', 'ianitores.bootstrap'], env=concurrent,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for _ in range(2)]
        try:
            for child in children:
                _, error = child.communicate(timeout=20)
                assert child.returncode == 0, error.decode()
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        with sqlite3.connect(concurrent['IANITORES_SQLITE_PATH']) as connection:
            assert connection.execute('SELECT COUNT(*) FROM control_installation').fetchone()[0] == 1
    print('PASS: fresh HTTPS bootstrap, trusted SAN, restart identity, tmpfs reconstruction, secret rejection, private modes, concurrent initialization, scheduler with daemon delivery disabled, clean shutdown')


if __name__ == '__main__':
    main()
