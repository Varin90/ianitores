"""Run isolated field-delivery and webapp unit suites in SQLite and MySQL.

Run with Python and the Docker CLI, with this checkout at its host-visible path.
Uses existing images; no preview containers, ports or data are touched.
"""

import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'webapp' / 'tests'))
from container_smoke import docker
import mysql_smoke


def main():
    image = os.environ.get('IANITORES_TEST_WEBAPP_IMAGE', 'ianitores-webapp:configuration')
    os.environ['IANITORES_TEST_WEBAPP_IMAGE'] = image
    mounts = ('--mount', f'type=bind,source={ROOT},target=/repo,readonly',
              '-e', 'PYTHONPATH=/repo/webapp/src:/repo/daemon/src:/repo/dockers/tests')
    labels = ('control', 'test_configuration_delivery')
    print(docker('run', '--rm', '--read-only', '--cap-drop', 'ALL', '--network', 'none',
                 '--tmpfs', '/tmp:mode=1777', '-e', 'DJANGO_SETTINGS_MODULE=ianitores.testsettings',
                 *mounts, image, 'manage', 'test', *labels, '--noinput', '-v', '2'))
    print('PASS: SQLite configuration delivery and webapp unit suites')
    mysql_smoke.main(run_args=mounts, test_labels=labels)


if __name__ == '__main__':
    main()
