"""Short-lived native resolver. Commit only from a verified local archive cache."""
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import json
import os
from pathlib import Path
import platform
import sys


SUITES = ('resolute', 'resolute-security', 'resolute-updates')
COMPONENTS = ('main', 'universe', 'restricted', 'multiverse')
KEYRING = '/usr/share/keyrings/ubuntu-archive-keyring.gpg'
ANCHOR = '/usr/local/ubuntu.gpg' if Path('/usr/local/ianitores-install').is_file() else KEYRING
ARCHIVE = 'archive.ubuntu.com'
SECURITY = 'security.ubuntu.com'


def sources(directory):
    """Reject deployment drift; use only reviewed pockets in an empty index directory."""
    parts = Path('/etc/apt/sources.list.d')
    if Path('/etc/apt/preferences').exists() or any(Path('/etc/apt/preferences.d').iterdir()):
        raise ValueError('Unreviewed pin configuration')
    legacy = Path('/etc/apt/sources.list')
    if ((legacy.exists() and any(line.split('#', 1)[0].strip() for line in legacy.read_text().splitlines()))
            or set(parts.iterdir()) != {parts / 'ubuntu.sources'}):
        raise ValueError('Unexpected sources')
    lines = [line.strip() for line in (parts / 'ubuntu.sources').read_text().splitlines()
             if line.strip() and not line.startswith('#')]
    expected = []
    for host, suites in ((ARCHIVE, 'resolute resolute-updates resolute-backports'),
                         (SECURITY, 'resolute-security')):
        expected.extend(['Types: deb', f'URIs: http://{host}/ubuntu/', f'Suites: {suites}',
                         'Components: ' + ' '.join(COMPONENTS), 'Signed-By: ' + KEYRING])
    if lines != expected:
        raise ValueError('Unexpected sources')
    (directory / 'sources.list').write_text(''.join(
        f'deb [signed-by={ANCHOR}] http://{SECURITY if suite == SUITES[1] else ARCHIVE}/ubuntu/ '
        f'{suite} {" ".join(COMPONENTS)}\n' for suite in SUITES))
    (directory / 'lists').mkdir()
    (directory / 'empty').mkdir()
    # APT_CONFIG is read before apt.conf.d. Avoid external hooks, overrides,
    # third-party keys, cached package files and fallback to a previous scan.
    (directory / 'apt.conf').write_text(f'''
Dir::Etc::parts "{directory}/empty";
Dir::Etc::main "/dev/null";
Dir::Etc::sourcelist "{directory}/sources.list";
Dir::Etc::sourceparts "{directory}/empty";
Dir::State::lists "{directory}/lists";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Acquire::Languages "none";
Acquire::GzipIndexes "true";
Acquire::AllowInsecureRepositories "false";
Acquire::Check-Date "true";
Acquire::Check-Valid-Until "true";
Acquire::http::AllowRedirect "false";
Acquire::http::Timeout "15";
Acquire::Retries "1";
APT::Update::Error-Mode "any";
APT::Install-Recommends "false";
APT::Install-Suggests "false";
Dir::Cache::archives "{directory}/archives/";
DPkg::Options:: "--force-confold";
DPkg::Use-Pty "false";
''')


def validate_releases(directory, now):
    # APT has authenticated the fresh InRelease files. Also check suite
    # identity and cap age for rolling pockets without a Valid-Until header.
    seen = set()
    for path in (directory / 'lists').glob('*_InRelease'):
        with path.open('rb') as stream:
            header = stream.read(4096).decode('ascii').split('MD5Sum:')[0]
        fields = dict(line.split(': ', 1) for line in header.splitlines() if ': ' in line)
        suite = fields['Suite']
        host = SECURITY if suite == SUITES[1] else ARCHIVE
        if (suite not in SUITES or suite in seen or fields['Origin'] != 'Ubuntu'
                or fields['Codename'] != 'resolute' or fields['Version'] != '26.04'
                or path.name != f'{host}_ubuntu_dists_{suite}_InRelease'):
            raise ValueError('Unexpected release')
        issued = parsedate_to_datetime(fields['Date'])
        if (issued > now + timedelta(seconds=10)
                or suite != 'resolute' and now - issued > timedelta(days=7)
                or 'Valid-Until' in fields and parsedate_to_datetime(fields['Valid-Until']) <= now):
            raise ValueError('Invalid release time')
        seen.add(suite)
    if seen != set(SUITES):
        raise ValueError('Incomplete indexes')


def origins(version):
    return sorted({(origin.archive, origin.component) for origin in version.origins
                   if origin.trusted and origin.origin == 'Ubuntu' and origin.codename == 'resolute'
                   and origin.archive in SUITES and origin.component in COMPONENTS
                   and origin.site == (SECURITY if origin.archive == SUITES[1] else ARCHIVE)})


def classify(package, compare, held):
    installed = package.installed
    candidate = package.candidate
    available = [v for v in package.versions if compare(v.version, installed.version) > 0]
    secure = next((v for v in available if any(s == SUITES[1] for s, _ in origins(v))), None)
    trusted = origins(candidate) if candidate else []
    newer = bool(candidate and compare(candidate.version, installed.version) > 0)
    # APT can bypass phasing in containers with no stable machine ID.
    # Defer every incomplete rollout, even when the local resolver opts in.
    phased = bool(available and (package.phasing_applied or any(
        int(getattr(v, 'record', {}).get('Phased-Update-Percentage', '100')) != 100
        for v in available)))
    if not candidate:
        status = 'unknown'
    elif not trusted:
        status = 'blocked' if available else 'unsupported'
    elif held:
        status = 'held'
    elif phased:
        status = 'phased'
    elif package.is_inst_broken or (available and not newer) or compare(candidate.version, installed.version) < 0:
        status = 'blocked'
    elif newer:
        status = 'security' if secure and secure.version == candidate.version else 'stable'
    else:
        status = 'current'
    return {'name': package.shortname, 'architecture': installed.architecture,
            'installed': installed.version, 'candidate': candidate.version if candidate else None,
            'origin': 'Ubuntu' if trusted else None, 'origins': trusted,
            'security_version': secure.version if secure else None,
            'held': held, 'phased': phased, 'status': status,
            'bytes': candidate.size if newer and trusted else 0,
            'sha256': getattr(candidate, 'sha256', None) if newer and trusted else None,
            'unpacked': getattr(candidate, 'installed_size', 0) if newer and trusted else 0}


def resolve(cache, mode):
    """Keep only additive, trusted solutions. Never ask APT to remove conflicts."""
    import apt_pkg
    allowed = SUITES[:2] if mode == 'security' else SUITES
    cache.clear()
    if cache.broken_count:
        return []
    def eligible(pkg):
        v = pkg.candidate
        return (v and pkg._pkg.selected_state != apt_pkg.SELSTATE_HOLD
                and not pkg.phasing_applied and int(v.record.get('Phased-Update-Percentage', '100')) == 100
                and any(s in allowed for s, _ in origins(v)) and v.sha256 and v.size > 0
                and (not pkg.installed or apt_pkg.version_compare(v.version, pkg.installed.version) > 0))

    roots = []
    for pkg in cache:
        if not pkg.is_installed or not pkg.is_upgradable:
            continue
        if mode == 'security':
            version = next((v for v in pkg.versions if any(s == SUITES[1] for s, _ in origins(v))), None)
            if not version:
                continue
            pkg.candidate = version
        if eligible(pkg):
            roots.append(pkg)

    def valid():
        return not cache.broken_count and all(
            not p.marked_delete and (p.marked_install or p.marked_upgrade) and eligible(p)
            for p in cache.get_changes())

    def mark(pkg):
        pkg.mark_install(auto_fix=False, auto_inst=True, from_user=not pkg.is_auto_installed)

    accepted = []
    for pkg in roots:
        mark(pkg)
        if valid() and pkg.marked_upgrade:
            accepted.append(pkg)
        else:
            # Reconstruct the last clean selection without the conflicting root.
            candidates = [(p, p.candidate) for p in roots]
            cache.clear()
            for p, version in candidates:
                p.candidate = version
            for p in accepted:
                mark(p)
    if not valid():
        raise ValueError('Unsafe solution')
    return sorted([{'name': p.shortname, 'architecture': p.candidate.architecture,
                    'installed': p.installed.version if p.installed else None,
                    'candidate': p.candidate.version, 'origins': [list(o) for o in origins(p.candidate)],
                    'sha256': p.candidate.sha256, 'bytes': p.candidate.size,
                    'unpacked': p.candidate.installed_size} for p in cache.get_changes()],
                  key=lambda p: (p['name'], p['architecture']))


def inventory():
    import apt
    import apt_pkg
    validate_releases(Path(os.environ['APT_CONFIG']).parent, datetime.now(timezone.utc))
    with apt.Cache() as cache:
        rows = [classify(p, apt_pkg.version_compare, p._pkg.selected_state == apt_pkg.SELSTATE_HOLD)
                for p in cache if p.is_installed]
    batches = {}
    for mode in ('security', 'stable'):
        with apt.Cache() as cache:
            batches[mode] = resolve(cache, mode)
    return {'packages': rows, 'batches': batches,
            'anchor_review': Path(ANCHOR).read_bytes() != Path(KEYRING).read_bytes()}


def archives(mode, install):
    import apt
    import apt_pkg
    from apt.progress.base import AcquireProgress
    validate_releases(Path(os.environ['APT_CONFIG']).parent, datetime.now(timezone.utc))
    with apt.Cache() as cache:
        if resolve(cache, mode) != json.load(sys.stdin):
            raise ValueError('Plan changed')
        if not install:
            cache.fetch_archives(progress=AcquireProgress(), allow_unauthenticated=False)
            return
        # All archives must already be in the private verified cache. Never
        # run an acquire loop or a second solver after authorizing commit.
        manager = apt_pkg.PackageManager(cache._depcache)
        fetcher = apt_pkg.Acquire()
        if not manager.get_archives(fetcher, cache._list, cache._records) or fetcher.fetch_needed:
            raise ValueError('Missing archives')
        with open('/dev/null', 'rb') as null:
            os.dup2(null.fileno(), 0)
        if manager.do_install() != manager.RESULT_COMPLETED:
            raise ValueError('Package manager failed')


def system():
    release = platform.freedesktop_os_release()
    if release['ID'] != 'ubuntu' or release['VERSION_ID'] != '26.04' or release['VERSION_CODENAME'] != 'resolute':
        raise ValueError('Unsupported system')
    return release['VERSION_ID']


if __name__ == '__main__':
    try:
        system()
        if sys.argv[1:2] in (['--download'], ['--commit']):
            archives(sys.argv[2], sys.argv[1] == '--commit')
            sys.exit(0)
        if sys.argv[1:] == ['--audit']:
            import apt
            with apt.Cache() as cache:
                sys.exit(int(bool(cache.broken_count)))
        print(json.dumps(inventory(), separators=(',', ':')))
    except Exception:
        sys.exit(1)
