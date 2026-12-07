"""Host-side test of the actual Apache container; never starts/calls the daemon."""
import json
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
    name = "ianitores-web-test-" + uuid4().hex[:10]
    volume = name + "-data"
    image = "ianitores-webapp:development"
    tests = str(Path(__file__).resolve().parent)
    root = "/var/lib/ianitores"
    environment = ["-e", "IANITORES_DATA_KEY_FILE=" + root + "/secrets/data-encryption.key",
                   "-e", "IANITORES_TLS_CERT_FILE=" + root + "/secrets/webapp-server.crt",
                   "-e", "IANITORES_TLS_KEY_FILE=" + root + "/secrets/webapp-server.key"]
    try:
        docker("volume", "create", volume)
        docker("run", "--rm", "--network", "none", "--user", "0:0", "-v", volume + ":" + root, image, "init-secrets", "--directory", root + "/secrets")
        docker("run", "--rm", "--network", "none", "-v", volume + ":" + root, "--entrypoint", "python3", image, "-c",
               "import secrets;from pathlib import Path;Path('/var/lib/ianitores/bootstrap-password').write_text(secrets.token_urlsafe(24))")
        docker("run", "--rm", "--network", "none", "-v", volume + ":" + root, *environment, image,
               "bootstrap-admin", "--username", "administrator", "--password-file", root + "/bootstrap-password")
        docker("run", "-d", "--name", name, "--init", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
               "--tmpfs", "/tmp:size=16m,mode=1777", "--tmpfs", "/run/ianitores:size=16m,uid=10001,gid=10001,mode=0700",
               "-v", volume + ":" + root, "--mount", f"type=bind,source={tests},target=/tests,readonly", *environment, image)
        for _ in range(40):
            result = subprocess.run(["docker", "exec", name, "ianitores-webapp", "healthcheck"], capture_output=True)
            if result.returncode == 0:
                break
            state = json.loads(docker("inspect", name))[0]["State"]
            if not state["Running"]:
                raise RuntimeError("Apache container exited before readiness")
            time.sleep(0.5)
        else:
            raise RuntimeError("Webapp did not become ready")
        print(docker("exec", name, "python3", "/tests/probe.py"))
        review = Path(__file__).resolve().parents[2] / "agents_files" / "webapp-review"
        review.mkdir(parents=True, exist_ok=True)
        docker("cp", name + ":" + root + "/preview.html", str(review / "preview.html"))
        docker("restart", "--time", "20", name)
        for _ in range(40):
            result = subprocess.run(["docker", "exec", name, "ianitores-webapp", "healthcheck"], capture_output=True)
            if result.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("Webapp did not recover after container restart")
        # Inspect the existing DB-backed bundle after restart, without exporting keys.
        import re
        preview = (review / "preview.html").read_text(encoding="utf-8")
        ident = re.search(r"/instances/([a-f0-9-]{36})/", preview).group(1)
        inspected = docker("exec", name, "ianitores-webapp", "inspect-bundle", "--instance", ident)
        assert "server 10.88.0.0 255.255.255.0" in inspected and "BEGIN PRIVATE KEY" not in inspected
        docker("stop", "--time", "20", name)
        state = json.loads(docker("inspect", name))[0]["State"]
        assert state["ExitCode"] in (0, 143), "Unclean Apache shutdown"
        print("PASS: UID 10001, read-only root, no capabilities, healthcheck, persistent configuration after restart, graceful shutdown; independent webapp component test")
    except Exception:
        result = subprocess.run(["docker", "logs", name], text=True, capture_output=True)
        print(result.stdout[-6000:], result.stderr[-3000:])
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        subprocess.run(["docker", "volume", "rm", volume], capture_output=True)


if __name__ == "__main__":
    main()
