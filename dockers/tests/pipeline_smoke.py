"""Host orchestrator: actual Apache -> mTLS daemon -> OpenVPN -> HTTP target.

Build both development images first. No published ports, existing deployments,
host installations or host secret files; all test resources removed in finally.
"""

import json
import os
import base64
from pathlib import Path
import subprocess
import time
from uuid import uuid4


def docker(*args):
    result = subprocess.run(["docker", *args], text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result.stdout.strip()


def main():
    prefix = "ianitores-pipeline-" + uuid4().hex[:10]
    root = Path(__file__).resolve().parents[2]
    mount = ["--mount", f"type=bind,source={root / 'dockers/tests'},target=/tests,readonly"]
    daemon_tests = ["--mount", f"type=bind,source={root / 'daemon/tests'},target=/daemon-tests,readonly"]
    control, egress = prefix + "-control", prefix + "-egress"
    web, daemon, target = (prefix + s for s in ("-web", "-daemon", "-target"))
    web_data, daemon_secrets, profiles = (prefix + s for s in ("-web-data", "-daemon-secrets", "-profiles"))
    daemon_image = os.getenv('IANITORES_TEST_DAEMON_IMAGE', 'ianitores-daemon:development')
    web_image = os.getenv('IANITORES_TEST_WEBAPP_IMAGE', 'ianitores-webapp:development')
    base = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--tmpfs", "/tmp:mode=1777"]
    vpn = [*base, "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", '--sysctl', 'net.ipv6.conf.all.disable_ipv6=0']
    env = ["-e", "IANITORES_MAIN_SECRET=" + base64.urlsafe_b64encode(os.urandom(32)).decode(),
           "-e", "IANITORES_INIT_TOKEN=" + base64.urlsafe_b64encode(os.urandom(32)).decode()]

    def web_probe(*args):
        print(docker("exec", web, "python3", "/tests/pipeline_web.py", *args), flush=True)

    def ready(name, executable):
        for _ in range(60):
            if subprocess.run(["docker", "exec", name, executable, "healthcheck"], capture_output=True).returncode == 0:
                return
            time.sleep(0.5)
        raise AssertionError(name + " did not become ready")

    def client(phase, name="Alpha", *extra):
        print(docker("run", "--rm", "--network", control, "--group-add", "10001", *vpn, *mount, "-v", profiles + ":/profiles:ro",
              "--entrypoint", "python3", daemon_image, "/tests/pipeline_vpn.py", phase, name, *extra), flush=True)

    def report():
        text = docker("exec", web, "python3", "-c",
            "import django;django.setup();import json;from control.controller import Transport;print(json.dumps(Transport().request('/v2/status')))")
        return json.loads(text)

    def offline_report():
        return json.loads(docker('run', '--rm', '--network', control, '-v', web_data + ':/var/lib/ianitores',
            *env, web_image, 'manage', 'shell', '-v', '0', '-c',
            "import json;from control.controller import Transport;print(json.dumps(Transport().request('/v2/status')))"))

    try:
        docker("network", "create", "--internal", control)
        docker("network", "create", '--ipv6', egress)
        for volume in (web_data, daemon_secrets, profiles):
            docker("volume", "create", volume)
        docker("run", "--rm", "--network", "none", *mount, *daemon_tests,
               "-v", web_data + ":/web", "-v", daemon_secrets + ":/daemon-secrets", "-v", profiles + ":/profiles",
               "--user", "0:0", "-v", web_data + ":/var/lib/ianitores", *env, "--entrypoint", "python3", web_image, "/tests/pipeline_provision.py")
        docker("run", "--rm", "--network", "none", "-v", web_data + ":/var/lib/ianitores", *env, web_image,
               "bootstrap-admin", "--username", "administrator", "--password-file", "/var/lib/ianitores/bootstrap-password")
        docker("run", "-d", "--name", target, "--network", egress, *vpn, *daemon_tests,
               "--entrypoint", "python3", daemon_image, "/daemon-tests/container_probe.py", "target")
        docker("create", "--name", daemon, "--network", control, "--network-alias", "openvpn", "--init", *vpn,
               "--sysctl", "net.ipv4.ip_forward=1", '--sysctl', 'net.ipv6.conf.all.forwarding=1', "--tmpfs", "/run/ianitores:size=32m,mode=0700",
               "-v", daemon_secrets + ":/var/lib/ianitores-daemon", daemon_image)
        docker("network", "connect", "--gw-priority", "1", egress, daemon)
        docker("start", daemon)
        ready(daemon, "ianitores-daemon")
        target_ip = json.loads(docker("inspect", target))[0]["NetworkSettings"]["Networks"][egress]["IPAddress"]
        target_ipv6 = json.loads(docker('inspect', target))[0]['NetworkSettings']['Networks'][egress]['GlobalIPv6Address']
        def route():
            docker("exec", daemon, "ip", "route", "replace", "203.0.113.0/24", "via", target_ip)
            docker('exec', daemon, 'ip', '-6', 'route', 'replace', 'fd99::/64', 'via', target_ipv6)
        route()
        docker("run", "-d", "--name", web, "--network", control, "--init", *base,
               "--tmpfs", "/run/ianitores:size=16m,uid=10001,gid=10001,mode=0700", *mount,
               "-v", web_data + ":/var/lib/ianitores", "-v", profiles + ":/profiles", *env,
               "-e", "IANITORES_DAEMON_DELIVERY=1", web_image)
        ready(web, "ianitores-webapp")
        web_probe("setup")
        first = report()
        client("connect")
        web_probe('attached-block', target_ip)
        web_probe('attached-enable')
        client('attached', 'Alpha', target_ip)
        web_probe('attached-disable')
        client('blocked')
        web_probe('attached-clear')
        client('connect')
        # Identical full-snapshot retries must not restart any child.
        pids = docker("exec", daemon, "python3", "-c", "from pathlib import Path;print(sorted(p.name for p in Path('/proc').iterdir() if p.name.isdigit() and (p/'comm').read_text().strip()=='openvpn'))")
        time.sleep(3)
        assert pids == docker("exec", daemon, "python3", "-c", "from pathlib import Path;print(sorted(p.name for p in Path('/proc').iterdir() if p.name.isdigit() and (p/'comm').read_text().strip()=='openvpn'))")
        docker("stop", "--time", "30", web)
        client("connect")
        print("PASS: controller outage leaves valid VPNs running", flush=True)
        docker("restart", "--time", "30", daemon)
        ready(daemon, "ianitores-daemon")
        # Read status only; no controller or snapshot delivery while management is down.
        recovered = offline_report()
        assert len(recovered['instances']) == 2 and recovered['boot_id'] != first['boot_id']
        assert recovered['sequence'] >= first['sequence']
        route()
        client('connect')
        print('PASS: daemon restart restores saved VPN traffic while management is stopped', flush=True)
        docker("start", web)
        ready(web, "ianitores-webapp")
        web_probe("wait", "running", "running")
        assert report()["boot_id"] != first["boot_id"]
        client("connect")
        print("PASS: management reconnects to restored daemon with fresh observations", flush=True)
        web_probe("revoke")
        client("revoked")
        docker('stop', '--time', '30', web)
        docker("restart", "--time", "30", daemon)
        ready(daemon, "ianitores-daemon")
        route()
        client("connect", "Beta")
        client("revoked")
        docker('start', web)
        ready(web, 'ianitores-webapp')
        web_probe('wait', 'running', 'running')
        print("PASS: revocation survives offline restart before management redelivery", flush=True)
        web_probe("stop")
        web_probe("retire")
        docker('stop', '--time', '30', web)
        docker("restart", "--time", "30", daemon)
        ready(daemon, "ianitores-daemon")
        assert sorted(i['desired_state'] for i in offline_report()['instances']) == ['deleted', 'stopped']
        docker('start', web)
        ready(web, 'ianitores-webapp')
        web_probe("wait", "stopped", "stopped")
        state = report()
        assert sorted(i["desired_state"] for i in state["instances"]) == ["deleted", "stopped"]
        assert docker("exec", daemon, "python3", "-c", "from pathlib import Path;print(list(Path('/run/ianitores/instances').glob('*/server.key')))") == "[]"
        mounts = json.loads(docker("inspect", daemon))[0]["Mounts"]
        # Test fixture pairing is the only durable mount; production pairing uses
        # the writable container layer. No management DB is exposed to the daemon.
        assert all(m["Destination"] == "/var/lib/ianitores-daemon" and m["RW"] for m in mounts)
        print("PASS: deletion/stopped intent persists; snapshots stored separately from ephemeral process files", flush=True)
        for name in (web, daemon):
            docker("stop", "--time", "30", name)
            assert json.loads(docker("inspect", name))[0]["State"]["ExitCode"] == 0
        print("PASS: full pipeline and graceful shutdown", flush=True)
    except Exception:
        for name in (web, daemon, target):
            result = subprocess.run(["docker", "logs", "--tail", "20", name], text=True, capture_output=True)
            print(name, result.stdout, result.stderr, flush=True)
        raise
    finally:
        for name in (web, daemon, target):
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        for volume in (web_data, daemon_secrets, profiles):
            subprocess.run(["docker", "volume", "rm", volume], capture_output=True)
        for network in (control, egress):
            subprocess.run(["docker", "network", "rm", network], capture_output=True)


if __name__ == "__main__":
    main()
