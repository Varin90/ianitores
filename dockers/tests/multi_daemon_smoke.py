"""Disposable Apache + two actual enrolled daemons; no preview or host ports."""
import base64
import json
import os
from pathlib import Path
import subprocess
import time
from uuid import uuid4
from pipeline_smoke import docker


def main():
    root = Path(__file__).resolve().parents[2]
    prefix = 'ianitores-multi-' + uuid4().hex[:8]
    network, volume, web = prefix + '-net', prefix + '-db', prefix + '-web'
    profiles = prefix + '-profiles'
    first, second = prefix + '-first', prefix + '-second'
    web_image = os.getenv('IANITORES_TEST_WEBAPP_IMAGE', 'ianitores-webapp:configuration')
    daemon_image = os.getenv('IANITORES_TEST_DAEMON_IMAGE', 'ianitores-daemon:configuration')
    env = ['-e', 'IANITORES_MAIN_SECRET=' + base64.urlsafe_b64encode(os.urandom(32)).decode(),
           '-e', 'IANITORES_INIT_TOKEN=' + base64.urlsafe_b64encode(os.urandom(32)).decode()]
    mounts = ['--mount', f'type=bind,source={root / "dockers/tests"},target=/tests,readonly']
    base = ['--cap-drop', 'ALL', '--tmpfs', '/tmp:mode=1777']

    def probe(phase, *args):
        return docker('exec', web, 'python3', '/tests/multi_daemon_probe.py', phase, *args)

    def ready(name, executable):
        for _ in range(120):
            if subprocess.run(['docker', 'exec', name, executable, 'healthcheck'], capture_output=True).returncode == 0:
                return
            time.sleep(0.5)
        raise AssertionError('Test container did not become ready')

    def launch(name, alias):
        info = json.loads(probe('info', alias))
        docker('run', '-d', '--name', name, '--network', network, '--network-alias', alias,
            '--init', *base, '--cap-add', 'NET_ADMIN', '--device', '/dev/net/tun',
            '--sysctl', 'net.ipv4.ip_forward=1', '--tmpfs', '/run/ianitores:mode=0700',
            '--mount', f'type=bind,source={root / "daemon/src"},target=/usr/local/lib/ianitores,readonly',
            *env[2:], '-e', 'IANITORES_DAEMON_ID=' + info['id'], '-e', 'IANITORES_WEBAPP_URL=https://webapp:8443',
            '-e', 'IANITORES_WEBAPP_CA_B64=' + info['ca'], daemon_image)
        ready(name, 'ianitores-daemon')

    try:
        docker('network', 'create', '--internal', network)
        docker('volume', 'create', volume)
        profile_mount = []
        if os.getenv('IANITORES_TEST_CREDENTIAL_DELIVERY') == '1':
            docker('volume', 'create', profiles)
            docker('run', '--rm', '--network', 'none', '--user', '0', '-v', profiles + ':/profiles',
                   '--entrypoint', 'sh', daemon_image, '-c', 'chown 10001:10001 /profiles && chmod 750 /profiles')
            profile_mount = ['-v', profiles + ':/profiles']
        docker('run', '-d', '--name', web, '--network', network, '--network-alias', 'webapp', '--network-alias', 'webapp-refresh', '--init',
            *base, '--read-only', '--tmpfs', '/run/ianitores:uid=10001,gid=10001,mode=0700',
            '--mount', f'type=bind,source={root / "webapp/src"},target=/app,readonly', *mounts,
            '-v', volume + ':/var/lib/ianitores', *profile_mount, *env, '-e', 'IANITORES_DAEMON_DELIVERY=1', web_image)
        ready(web, 'ianitores-webapp')
        print(probe('setup'), flush=True)
        launch(first, 'openvpn'); launch(second, 'second')
        print(probe('instances'), flush=True)
        if os.getenv('IANITORES_TEST_CREDENTIAL_DELIVERY') == '1':
            result = subprocess.run(['docker', 'exec', web, 'python3', '/tests/credential_delivery_probe.py'], capture_output=True, text=True)
            print(result.stdout, flush=True)
            if result.returncode:
                raise RuntimeError(result.stderr)
            address = docker('inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', first)
            for phase in ('new', 'old'):
                print(docker('run', '--rm', '--network', network, '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN',
                    '--group-add', '10001',
                    '--device', '/dev/net/tun', '--tmpfs', '/tmp:mode=1777', '--add-host', 'vpn.example.test:' + address,
                    '-v', profiles + ':/profiles:ro', *mounts, '--entrypoint', 'python3', daemon_image,
                    '/tests/credential_client_probe.py', phase), flush=True)
            for name in (first, second):
                docker('restart', '--time', '30', name)
                ready(name, 'ianitores-daemon')
            print(docker('exec', web, 'python3', '/tests/credential_delivery_probe.py', 'restarted'), flush=True)
            return
        print(probe('security'), flush=True)
        docker('stop', '--time', '30', first)
        print(probe('offline'), flush=True)
        docker('start', first); ready(first, 'ianitores-daemon')
        print(probe('reconnected'), flush=True)
        # Saved owner wins over changed deployment inputs; no secrets printed.
        docker('exec', '-e', 'IANITORES_WEBAPP_URL=https://attacker', first, 'python3', '-c',
            "import asyncio;from ianitores_daemon.enrollment import provision;o,b=asyncio.run(provision());assert o['webapp_url']=='https://webapp:8443'")
        print(probe('revoke'), flush=True)
        docker('restart', '--time', '30', first); ready(first, 'ianitores-daemon')
        time.sleep(1)
        docker('exec', first, 'python3', '-c',
            "from pathlib import Path;assert Path('/var/lib/ianitores-daemon/revoked.json').exists();assert not any(p.name.isdigit() and (p/'comm').read_text().strip()=='openvpn' for p in Path('/proc').iterdir())")
        print('PASS: revocation survives daemon restart without reopening bootstrap', flush=True)
        print(probe('replace'), flush=True)
        docker('rm', '-f', first)
        launch(first, 'openvpn')
        print(probe('replacement-ready'), flush=True)
    finally:
        for name in (web, first, second):
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        subprocess.run(['docker', 'volume', 'rm', volume], capture_output=True)
        subprocess.run(['docker', 'volume', 'rm', profiles], capture_output=True)
        subprocess.run(['docker', 'network', 'rm', network], capture_output=True)


if __name__ == '__main__':
    main()
