"""Final-byte metadata producers. No key generation, signing, or trust enrollment."""
from pathlib import Path, PurePosixPath
import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time

MAX_FILE = 4 * 1024 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024 * 1024
MAX_JSON = 16 * 1024 * 1024
MAX_ENTRIES = 32768
PRODUCT = 'metadata'
PACKAGE = 'ki-metadata-workbench'
APP_ID = 'industries.kuykendall.metadata'


def require(value, message='Invalid release input'):
    if not value:
        raise ValueError(message)


def canonical(value):
    count = 0
    def visit(item, depth):
        nonlocal count
        count += 1
        require(count <= 100000 and depth <= 32)
        if item is None or isinstance(item, bool):
            return
        if isinstance(item, int):
            require(abs(item) <= 9007199254740991)
            return
        if isinstance(item, str):
            item.encode('utf-8', errors='strict')
            return
        if isinstance(item, list):
            require(len(item) <= MAX_ENTRIES)
            for child in item:
                visit(child, depth + 1)
            return
        require(isinstance(item, dict) and len(item) <= MAX_ENTRIES)
        for key, child in item.items():
            require(isinstance(key, str))
            key.encode('utf-8', errors='strict')
            visit(child, depth + 1)
    visit(value, 0)
    data = json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')
    require(0 < len(data) <= MAX_JSON)
    return data


def read_json(path, maximum=MAX_JSON):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum)
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'Duplicate JSON key')
            result[key] = value
        return result
    return json.loads(path.read_bytes().decode('utf-8-sig'), object_pairs_hook=distinct)


def safe_relative(value, empty=False):
    require(isinstance(value, str) and len(value) <= 1024 and
            ((empty and value == '') or (value and not value.startswith('/') and
             '\\' not in value and ':' not in value and
             all(part not in {'', '.', '..'} for part in value.split('/')))) and
            not any(ord(char) < 32 or ord(char) == 127 for char in value))
    value.encode('utf-8', errors='strict')
    return value


def snapshot(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def identity(file, file_name=None, maximum=MAX_FILE):
    file = Path(file)
    before = file.lstat()
    require(stat.S_ISREG(before.st_mode) and not file.is_symlink() and
            0 <= before.st_size <= maximum, 'Invalid release file')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
    descriptor = os.open(file, flags)
    try:
        require(snapshot(os.fstat(descriptor)) == snapshot(before), 'Release file changed')
        sha256, sha512 = hashlib.sha256(), hashlib.sha512()
        with os.fdopen(os.dup(descriptor), 'rb') as stream:
            read = 0
            while chunk := stream.read(1024 * 1024):
                read += len(chunk)
                require(read <= before.st_size)
                sha256.update(chunk)
                sha512.update(chunk)
        require(read == before.st_size and snapshot(os.fstat(descriptor)) == snapshot(before) and
                snapshot(file.lstat()) == snapshot(before), 'Release file changed')
        return {'fileName': safe_relative(file_name or file.name), 'bytes': read,
                'sha256': sha256.hexdigest(), 'sha512': sha512.hexdigest()}
    finally:
        os.close(descriptor)


def same_identity(actual, expected):
    return all(actual.get(key) == expected.get(key) for key in ('bytes', 'sha256', 'sha512'))


def write_json(file, value):
    data = canonical(value)
    with Path(file).open('xb') as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    return identity(file)


def copy_bound(source, destination, expected=None):
    source, destination = Path(source), Path(destination)
    selected = expected or identity(source)
    require(same_identity(identity(source), selected), 'Release source changed')
    before = snapshot(source.lstat())
    completed = False
    created = False
    try:
        with source.open('rb') as origin, destination.open('xb') as output:
            created = True
            require(snapshot(os.fstat(origin.fileno())) == before)
            count = 0
            while chunk := origin.read(1024 * 1024):
                count += len(chunk)
                require(count <= selected['bytes'])
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
            require(count == selected['bytes'] and snapshot(os.fstat(origin.fileno())) == before)
        require(snapshot(source.lstat()) == before and same_identity(identity(destination), selected),
                'Release copy changed')
        completed = True
        return identity(destination)
    finally:
        if created and not completed:
            destination.unlink(missing_ok=True)


def source_inputs(root):
    names = ['package.json', 'package-lock.json', 'native/Cargo.toml', 'native/Cargo.lock',
             'vendor/manifest.json', 'build/linux.cjs', 'build/installer.nsh',
             'scripts/assemble-release.py', 'scripts/package-github-release.py',
             'scripts/package-linux-release.py', 'scripts/pqc_release.py',
             'scripts/pqc_release_intake.py', '.github/workflows/windows-release.yml']
    return [identity(Path(root) / name, name) for name in names]


def lockfiles(root):
    return [identity(Path(root) / name, name)
            for name in ('package-lock.json', 'native/Cargo.lock', 'vendor/manifest.json')]


def runtime_inventory(runtime, package, platform):
    runtime = Path(runtime).absolute()
    require(runtime.resolve(strict=True) == runtime and runtime.is_dir() and
            package['name'] == PACKAGE and package['build']['appId'] == APP_ID and
            platform in {'win32', 'linux'} and re.fullmatch(r'\d+\.\d+\.\d+', package['version']))
    suffix = '.exe' if platform == 'win32' else ''
    electron = 'KI Metadata Workbench.exe' if platform == 'win32' else PACKAGE
    entry_points = {'electron': electron, 'native': 'resources/bin/ki-meta' + suffix,
                    'application': 'resources/app.asar', 'preload': 'electron/preload.cjs'}
    tools = [{'name': 'exiftool', 'binary': 'resources/bin/exiftool/exiftool' + suffix,
              'root': 'resources/bin/exiftool'},
             {'name': 'ffmpeg', 'binary': 'resources/bin/ffmpeg' + suffix, 'root': 'resources/bin'},
             {'name': 'ffprobe', 'binary': 'resources/bin/ffprobe' + suffix, 'root': 'resources/bin'}]
    roles = {entry_points[key]: key for key in ('electron', 'native', 'application')}
    roles.update({tool['binary']: 'tool:' + tool['name'] for tool in tools})
    files, directories, states, directory_states, links = [], [], [], [], []
    pending, folded, ordinary, total = [('', runtime)], set(), set(), 0
    while pending:
        relative, directory = pending.pop()
        require(len(directories) < MAX_ENTRIES)
        safe_relative(relative, empty=True)
        require(not directory.is_symlink() and directory.is_dir())
        directories.append(relative)
        entries = sorted(directory.iterdir(), key=lambda path: path.name.encode('utf-8'))
        require(len(entries) <= MAX_ENTRIES)
        directory_states.append((directory, [(path.name, snapshot(path.lstat())) for path in entries]))
        for path in entries:
            name = safe_relative(path.relative_to(runtime).as_posix())
            collision = name.casefold() if platform == 'win32' else name
            require(collision not in folded, 'Duplicate runtime path')
            folded.add(collision)
            current = path.lstat()
            if stat.S_ISDIR(current.st_mode):
                require(len(directories) + len(pending) < MAX_ENTRIES)
                pending.append((name, path))
                continue
            require(len(files) < MAX_ENTRIES)
            role = roles.get(name)
            kind = ('application' if role == 'application' else
                    'executable' if role else
                    'license' if name.startswith('resources/licenses/') else
                    'library' if re.search(r'(?i)(?:\.dll|\.dylib|\.so(?:\.[0-9]+)*)$', name) else 'runtime')
            if stat.S_ISLNK(current.st_mode):
                link = os.readlink(path)
                require(link and len(link) <= 4096 and '\0' not in link)
                encoded = link.encode('utf-8', errors='strict')
                row = {'bytes': len(encoded), 'sha256': hashlib.sha256(encoded).hexdigest(),
                       'sha512': hashlib.sha512(encoded).hexdigest()}
                links.append((path, link, snapshot(current)))
            else:
                require(stat.S_ISREG(current.st_mode), 'Unsupported runtime file')
                row = identity(path, name)
                row.pop('fileName')
                link = None
                ordinary.add(path.resolve(strict=True))
                states.append((path, snapshot(current)))
            total += row['bytes']
            require(total <= MAX_TOTAL)
            files.append({'path': name, **row, 'kind': kind, 'role': role, 'link': link})
    require(all(name in {row['path'] for row in files} for name in roles), 'Missing runtime entry')
    for path, target, before in links:
        require(path.resolve(strict=True) in ordinary and snapshot(path.lstat()) == before and
                os.readlink(path) == target, 'Unbound runtime symlink')
    for path, before in states:
        require(snapshot(path.lstat()) == before, 'Runtime file changed')
    for directory, before in directory_states:
        after = sorted(directory.iterdir(), key=lambda path: path.name.encode('utf-8'))
        require([(path.name, snapshot(path.lstat())) for path in after] == before, 'Runtime directory changed')
    result = {'schema': 'ki.metadata.runtime-inventory.v1', 'schemaVersion': 1,
              'product': PRODUCT, 'packageName': PACKAGE, 'appId': APP_ID,
              'version': package['version'], 'platform': platform, 'architecture': 'x64',
              'files': sorted(files, key=lambda row: row['path'].encode('utf-8')),
              'directories': sorted(directories, key=lambda value: value.encode('utf-8')),
              'entryPoints': entry_points, 'tools': tools}
    canonical(result)
    return result


def vendor_pins(root, runtime, platform):
    root, runtime = Path(root), Path(runtime)
    if platform == 'win32':
        manifest = read_json(root / 'vendor/manifest.json')
        records = []
        for row in manifest['engines']:
            relative = safe_relative(row['file'])
            actual = identity(runtime / 'resources/bin' / relative, relative)
            require(actual['bytes'] == row['size'] and actual['sha256'] == row['sha256'],
                    'Vendor checksum changed')
            records.append(actual)
        return {'manifest': identity(root / 'vendor/manifest.json', 'vendor/manifest.json'),
                'engines': records}
    manifest_file = root / 'vendor/linux-x64/linux-tools-build.json'
    manifest = read_json(manifest_file)
    engines, sources = [], []
    for row in manifest['engines']:
        actual = identity(runtime / 'resources/bin' / safe_relative(row['file']), row['file'])
        require(actual['bytes'] == row['bytes'] and actual['sha256'] == row['sha256'])
        engines.append(actual)
    for row in manifest['source_archives']:
        name = safe_relative(row['file'])
        actual = identity(root / 'vendor/licenses/source' / name, name)
        require(actual['sha256'] == row['sha256'], 'Vendor source checksum changed')
        sources.append(actual)
    return {'manifest': identity(manifest_file, 'vendor/linux-x64/linux-tools-build.json'),
            'engines': engines, 'sourceArchives': sources}


def evidence_bundle(root, destination, platform, names):
    records = []
    for name in names:
        path = Path(root) / 'release/ci-evidence' / safe_relative(name)
        record = identity(path)
        require(record['bytes'] <= MAX_JSON)
        payload = path.read_bytes()
        require(hashlib.sha256(payload).hexdigest() == record['sha256'] and
                hashlib.sha512(payload).hexdigest() == record['sha512'])
        records.append({'identity': record, 'encoding': 'base64',
                        'payload': base64.b64encode(payload).decode('ascii')})
    name = 'PQC_EVIDENCE-' + platform + '-x64.json'
    return write_json(Path(destination) / name, {
        'schema': 'ki.metadata.existing-evidence.v1', 'schemaVersion': 1,
        'platform': platform, 'architecture': 'x64', 'records': records})


def inventory_file(destination, runtime, package, platform, flavor):
    name = 'PQC_RUNTIME_INVENTORY-' + platform + '-' + flavor + '-x64.json'
    return {'platform': platform, **write_json(Path(destination) / name,
                                               runtime_inventory(runtime, package, platform))}


def _windows_absent(product_name):
    import winreg
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                key = winreg.OpenKey(hive, r'Software\Microsoft\Windows\CurrentVersion\Uninstall',
                                     0, winreg.KEY_READ | view)
            except FileNotFoundError:
                continue
            with key:
                for index in range(winreg.QueryInfoKey(key)[0]):
                    with winreg.OpenKey(key, winreg.EnumKey(key, index)) as installed:
                        try:
                            name = winreg.QueryValueEx(installed, 'DisplayName')[0]
                        except FileNotFoundError:
                            continue
                        require(name != product_name, 'Refusing to replace an existing installation')


def capture_windows(root, destination, package, setup):
    """Capture the actual NSIS-installed tree, including its generated uninstaller."""
    require(sys.platform == 'win32')
    _windows_absent(package['productName'])
    selected = identity(setup)
    parent = Path(root) / '.tmp'
    parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='pqc-nsis-', dir=parent) as temporary:
        install = Path(temporary) / 'application'
        require('"' not in str(install) and not any(ord(char) < 32 for char in str(install)))
        uninstaller = None
        try:
            require(same_identity(identity(setup), selected))
            # NSIS requires its final /D value to be unquoted. No shell is used.
            command = subprocess.list2cmdline([str(Path(setup).absolute())]) + ' /S /D=' + str(install)
            subprocess.run(command, executable=str(Path(setup).absolute()), cwd=temporary,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=180)
            candidates = [path for path in install.glob('*Uninstall*.exe')
                          if path.is_file() and not path.is_symlink()]
            require(len(candidates) == 1, 'Missing generated uninstaller')
            uninstaller = candidates[0]
            uninstall_identity = identity(uninstaller)
            record = inventory_file(destination, install, package, 'win32', 'nsis')
            require(same_identity(identity(uninstaller), uninstall_identity))
            return record
        finally:
            if uninstaller is None and install.is_dir():
                candidates = [path for path in install.glob('*Uninstall*.exe')
                              if path.is_file() and not path.is_symlink()]
                if len(candidates) == 1:
                    uninstaller = candidates[0]
            if uninstaller is not None:
                subprocess.run([str(uninstaller), '/S'], cwd=temporary,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=True, timeout=180)
                deadline = time.monotonic() + 30
                while (install / 'KI Metadata Workbench.exe').exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                require(not (install / 'KI Metadata Workbench.exe').exists(), 'Installer capture cleanup failed')
            _windows_absent(package['productName'])


def capture_linux(root, destination, package, appimage, deb):
    """Inventory each actual distribution payload without starting the desktop app."""
    require(sys.platform == 'linux')
    parent = Path(root) / '.tmp'
    parent.mkdir(mode=0o700, exist_ok=True)
    selected_image, selected_deb = identity(appimage), identity(deb)
    with tempfile.TemporaryDirectory(prefix='pqc-linux-', dir=parent) as temporary:
        stage = Path(temporary)
        image_stage, deb_stage = stage / 'appimage', stage / 'deb'
        image_stage.mkdir(mode=0o700)
        deb_stage.mkdir(mode=0o700)
        require(same_identity(identity(appimage), selected_image))
        appimage = Path(appimage).absolute()
        appimage.chmod(appimage.stat().st_mode | stat.S_IXUSR)
        subprocess.run([str(appimage), '--appimage-extract'], cwd=image_stage,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=180)
        image_root = image_stage / 'squashfs-root'
        image_record = inventory_file(destination, image_root, package, 'linux', 'appimage')
        require(same_identity(identity(deb), selected_deb))
        subprocess.run(['/usr/bin/dpkg-deb', '--extract', str(Path(deb).absolute()), str(deb_stage)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=180)
        candidates, pending, count = [], [deb_stage], 0
        while pending:
            directory = pending.pop()
            for path in directory.iterdir():
                count += 1
                require(count <= MAX_ENTRIES * 2)
                if path.is_symlink():
                    continue
                if path.is_dir():
                    pending.append(path)
                elif path.name == 'app.asar' and path.parent.name == 'resources':
                    candidates.append(path.parent.parent)
        require(len(candidates) == 1, 'Ambiguous Debian runtime root')
        deb_record = inventory_file(destination, candidates[0], package, 'linux', 'deb')
        require(same_identity(identity(appimage), selected_image) and same_identity(identity(deb), selected_deb))
        return [image_record, deb_record]
