"""Host-side Apache bootstrap acceptance; uses fresh credentials and private tmpfs."""
from pathlib import Path
import subprocess

def docker(*args):
    result = subprocess.run(['docker', *args], text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result.stdout.strip()

def main():
    tests = Path(__file__).resolve().parent
    print(docker('run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
        '--tmpfs', '/tmp:mode=1777', '--tmpfs', '/run/ianitores:uid=10001,gid=10001,mode=0700',
        '--mount', f'type=bind,source={tests},target=/tests,readonly', '--entrypoint', 'python3',
        'ianitores-webapp:development', '/tests/bootstrap_probe.py'))

if __name__ == '__main__':
    main()
