"""Run from the host with Python and Docker; creates and removes isolated resources.

Build ianitores-daemon:development first. No published ports or host secrets.
"""

import json
from pathlib import Path
import subprocess
from uuid import uuid4


def docker(*args):
    result = subprocess.run(["docker", *args], text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result.stdout.strip()


def main():
    prefix = "ianitores-test-" + uuid4().hex[:10]
    network, volume = prefix + "-net", prefix + "-data"
    egress = prefix + "-egress"
    server, target, client = (prefix + suffix for suffix in ("-server", "-target", "-client"))
    tests = str(Path(__file__).resolve().parent)
    image = "ianitores-daemon:development"
    test_mount = f"type=bind,source={tests},target=/tests,readonly"
    restriction = ["--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                   "--security-opt", "no-new-privileges:true", "--read-only", "--tmpfs", "/tmp:mode=1777", "--device", "/dev/net/tun"]
    try:
        docker("network", "create", "--internal", network)
        docker("network", "create", egress)
        docker("volume", "create", volume)
        docker("run", "--rm", "--network", "none", "--mount", test_mount, "-v", volume + ":/data",
               "--entrypoint", "python3", image, "/tests/container_probe.py", "provision")
        docker("run", "-d", "--name", target, "--network", egress, *restriction, "--mount", test_mount,
               "--entrypoint", "python3", image, "/tests/container_probe.py", "target")
        docker("create", "--name", server, "--network", network, "--network-alias", "openvpn", "--init", *restriction,
               "--sysctl", "net.ipv4.ip_forward=1", "--tmpfs", "/run/ianitores:mode=0700", "-v", volume + ":/data",
               "-e", "IANITORES_STATE_DIR=/data/state", "-e", "IANITORES_TLS_CERT_FILE=/data/server.crt",
               "-e", "IANITORES_TLS_KEY_FILE=/data/server.key", "-e", "IANITORES_CONTROL_CA_FILE=/data/control-ca.crt", image)
        docker("network", "connect", "--gw-priority", "1", egress, server)
        docker("start", server)
        info = json.loads(docker("inspect", target))[0]
        target_ip = info["NetworkSettings"]["Networks"][egress]["IPAddress"]
        docker("exec", server, "ip", "route", "add", "203.0.113.0/24", "via", target_ip)
        print(docker("run", "--rm", "--name", client, "--network", network, *restriction, "--mount", test_mount,
                     "-v", volume + ":/data:ro", "--entrypoint", "python3", image, "/tests/container_probe.py", "probe", target_ip))
        docker("exec", server, "ianitores-daemon", "healthcheck")
        docker("stop", "--time", "30", server)
        state = json.loads(docker("inspect", server))[0]["State"]
        assert state["ExitCode"] == 0, "Daemon did not shut down cleanly"
        print("PASS: service healthcheck and graceful container shutdown")
    except Exception:
        for name in (server, target):
            for command in (("ip", "-4", "route"), ("iptables", "-nvL"), ("iptables", "-t", "nat", "-nvL")):
                result = subprocess.run(["docker", "exec", name, *command], text=True, capture_output=True)
                print(name, " ".join(command), result.stdout, flush=True)
        raise
    finally:
        for name in (client, server, target):
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        subprocess.run(["docker", "volume", "rm", volume], capture_output=True)
        subprocess.run(["docker", "network", "rm", network], capture_output=True)
        subprocess.run(["docker", "network", "rm", egress], capture_output=True)


if __name__ == "__main__":
    main()
