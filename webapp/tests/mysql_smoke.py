"""Run migrations/model/workflow tests against a disposable official MySQL 8.4.

No published ports or daemon involved. Passwords stay in the temporary volume.
"""
import subprocess
import os
import time
from uuid import uuid4

from container_smoke import docker


def main(run_args=(), test_labels=('control',)):
    prefix = "ianitores-mysql-test-" + uuid4().hex[:8]
    network, volume, server = prefix + "-net", prefix + "-secrets", prefix + "-db"
    image = os.getenv('IANITORES_TEST_WEBAPP_IMAGE', 'ianitores-webapp:development')
    root = "/var/lib/ianitores"
    try:
        docker("network", "create", "--internal", network)
        docker("volume", "create", volume)
        docker("run", "--rm", "--network", "none", "-v", volume + ":" + root, "--entrypoint", "python3", image, "-c",
               "import secrets;from pathlib import Path;p=Path('/var/lib/ianitores');r=secrets.token_urlsafe(24);a=secrets.token_urlsafe(24);"
               "(p/'root-password').write_text(r);(p/'app-password').write_text(a);(p/'mysql.cnf').write_text('[client]\\nuser=root\\npassword='+r+'\\n');"
               "[(p/n).chmod(0o644) for n in ('root-password','app-password','mysql.cnf')]")
        docker("run", "-d", "--name", server, "--network", network, "--network-alias", "mysql", "-v", volume + ":/secrets:ro",
               "--tmpfs", "/var/lib/mysql:rw,size=1g", "-e", "MYSQL_DATABASE=ianitores", "-e", "MYSQL_USER=ianitores",
               "-e", "MYSQL_PASSWORD_FILE=/secrets/app-password", "-e", "MYSQL_ROOT_PASSWORD_FILE=/secrets/root-password", "mysql:8.4")
        for _ in range(90):
            result = subprocess.run(["docker", "exec", server, "mysql", "--defaults-extra-file=/secrets/mysql.cnf", "--protocol=TCP", "--host=127.0.0.1", "--execute=SELECT 1"], capture_output=True)
            if result.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("Disposable MySQL did not become ready")
        docker("exec", server, "mysql", "--defaults-extra-file=/secrets/mysql.cnf", "--protocol=TCP", "--host=127.0.0.1", "--execute=CREATE DATABASE test_ianitores; GRANT ALL ON test_ianitores.* TO 'ianitores'@'%';")
        print(docker("run", "--rm", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp:mode=1777", "--network", network,
                     "-v", volume + ":/secrets:ro", "-e", "DJANGO_SETTINGS_MODULE=ianitores.testsettings", "-e", "IANITORES_DB_DRIVER=mysql",
                     "-e", "IANITORES_MYSQL_PASSWORD_FILE=/secrets/app-password", "-e", "IANITORES_TEST_DATABASE=test_ianitores",
                     *run_args, image, "manage", "test", *test_labels, "--noinput", "--keepdb", "-v", "1"))
        print("PASS: MySQL migrations, queries, encrypted bundles and workflows; component suite runs without daemon")
    finally:
        subprocess.run(["docker", "rm", "-f", server], capture_output=True)
        subprocess.run(["docker", "volume", "rm", volume], capture_output=True)
        subprocess.run(["docker", "network", "rm", network], capture_output=True)


if __name__ == "__main__":
    main()
