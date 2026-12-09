"""Independent, public-only release intake. This module never signs or enrolls trust."""
from pathlib import Path
import base64
import ctypes
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import threading
import time
from pqc_release import (MAX_FILE, MAX_JSON, canonical, require, identity, same_identity,
                         copy_bound, snapshot, safe_relative, read_json)

ANCHOR_SCHEMA = 'ki.metadata.bootstrap-anchor.v1'
RELEASE_KEYS = {'schemaVersion', 'authority', 'product', 'packageName', 'appId', 'productName',
                'version', 'channel', 'platform', 'architecture', 'publishedAt', 'expiresAt',
                'releaseEpoch', 'minimumReleaseEpoch', 'minimumAcceptedEpoch', 'source',
                'packages', 'runtimeInventory', 'provenance', 'evidence'}
IMMUTABLE_KEYS = {'schemaVersion', 'product', 'packageName', 'appId', 'productName', 'version',
                  'platform', 'architecture', 'source', 'packages', 'runtimeInventory',
                  'provenance', 'evidence'}
SIDECARS = {'classical': ('PQC_RELEASE.ed25519.sig', 64),
            'postQuantum': ('PQC_RELEASE.ml-dsa-87.sig', 4627)}


def _object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'Duplicate authority field')
        value[key] = item
    return value


def _json(data, maximum=MAX_JSON, exact=False):
    require(isinstance(data, bytes) and 0 < len(data) <= maximum)
    value = json.loads(data.decode('utf-8'), object_pairs_hook=_object)
    if exact:
        require(canonical(value) == data, 'Noncanonical authority input')
    return value


def _absolute(value):
    require(isinstance(value, str) and 0 < len(value) <= 4096 and '\0' not in value)
    path = Path(value)
    require(path.is_absolute() and os.path.normpath(value) == value)
    if os.name == 'nt':
        require(re.match(r'^[A-Za-z]:[\\/]', value) is not None)
    return path


def _outside(path, candidate):
    require(path != candidate and candidate not in path.parents, 'Bootstrap must be independent of candidate')


def _windows_open(path, directory):
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    # Retain no-write/no-delete sharing before any independently pinned program starts.
    access = 0x80 if directory else 0x80000000
    flags = 0x00200000 | (0x02000000 if directory else 0)
    handle = kernel.CreateFileW(str(path), access, 1, None, 3, flags, None)
    require(handle not in (None, ctypes.c_void_p(-1).value), 'Protected bootstrap handle unavailable')
    return handle


def _windows_close(handle):
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    require(kernel.CloseHandle(handle), 'Protected bootstrap handle close failed')


class Held:
    def __init__(self, path, *, maximum=MAX_FILE, expected=None, candidate=None):
        self.path = _absolute(str(path))
        if candidate is not None:
            _outside(self.path, candidate)
        self.descriptor = None
        self.ancestors = []
        self.handles = []
        self.closed = False
        try:
            current = self.path
            for depth in range(129):
                info = current.lstat()
                require(not stat.S_ISLNK(info.st_mode) and
                        (stat.S_ISREG(info.st_mode) if current == self.path else stat.S_ISDIR(info.st_mode)))
                if os.name == 'nt':
                    require(getattr(info, 'st_file_attributes', 0) & 0x400 == 0, 'Reparse bootstrap path')
                    native = _windows_open(current, current != self.path)
                    if current == self.path:
                        import msvcrt
                        try:
                            self.descriptor = msvcrt.open_osfhandle(native, os.O_RDONLY | os.O_BINARY)
                        except BaseException:
                            _windows_close(native)
                            raise
                    else:
                        self.handles.append(native)
                else:
                    require(info.st_uid in (0, os.geteuid()))
                    sticky_root = stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
                    require(info.st_mode & 0o022 == 0 or sticky_root, 'Writable bootstrap ancestry')
                    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                    if current != self.path:
                        flags |= getattr(os, 'O_DIRECTORY', 0)
                    descriptor = os.open(current, flags)
                    if current == self.path:
                        self.descriptor = descriptor
                    else:
                        self.handles.append(descriptor)
                    require(snapshot(os.fstat(descriptor)) == snapshot(info))
                self.ancestors.append((current, snapshot(info)))
                if current.parent == current:
                    break
                current = current.parent
            else:
                raise ValueError('Bootstrap ancestry exceeds bound')
            require(os.path.normcase(str(self.path.resolve(strict=True))) == os.path.normcase(str(self.path)))
            self.before = snapshot(os.fstat(self.descriptor))
            require(self.before == self.ancestors[0][1] and 0 <= self.before[3] <= maximum)
            h256, h512, count = hashlib.sha256(), hashlib.sha512(), 0
            with os.fdopen(os.dup(self.descriptor), 'rb') as source:
                while chunk := source.read(1024 * 1024):
                    count += len(chunk)
                    require(count <= maximum)
                    h256.update(chunk)
                    h512.update(chunk)
            self.record = {'bytes': count, 'sha256': h256.hexdigest(), 'sha512': h512.hexdigest()}
            require(count == self.before[3])
            if expected:
                require(all(expected.get(key) == self.record[key] for key in self.record))
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        require(not self.closed and snapshot(os.fstat(self.descriptor)) == self.before,
                'Bootstrap changed')
        for path, before in self.ancestors:
            now = path.lstat()
            # Ancestor directory content can change; its identity and security cannot.
            require((snapshot(now) == before if path == self.path else
                     (now.st_dev, now.st_ino, now.st_mode) == before[:3]), 'Bootstrap path changed')
            if os.name == 'nt':
                require(getattr(now, 'st_file_attributes', 0) & 0x400 == 0)
            else:
                sticky_root = stat.S_ISDIR(now.st_mode) and now.st_uid == 0 and now.st_mode & stat.S_ISVTX
                require(now.st_uid in (0, os.geteuid()) and (now.st_mode & 0o022 == 0 or sticky_root))

    def read(self, maximum=MAX_JSON):
        self.check()
        require(self.record['bytes'] <= maximum)
        os.lseek(self.descriptor, 0, os.SEEK_SET)
        data = bytearray()
        while chunk := os.read(self.descriptor, min(1024 * 1024, maximum + 1 - len(data))):
            data.extend(chunk)
            require(len(data) <= maximum)
        require(len(data) == self.record['bytes'] and hashlib.sha256(data).hexdigest() == self.record['sha256'] and
                hashlib.sha512(data).hexdigest() == self.record['sha512'])
        self.check()
        return bytes(data)

    def close(self):
        if self.closed:
            return
        self.closed = True
        errors = []
        if self.descriptor is not None:
            try:
                os.close(self.descriptor)
            except OSError as error:
                errors.append(error)
        for handle in reversed(self.handles):
            try:
                _windows_close(handle) if os.name == 'nt' else os.close(handle)
            except Exception as error:
                errors.append(error)
        self.handles.clear()
        if errors:
            raise ValueError('Protected bootstrap cleanup failed')


def _run(arguments, *, cwd, check, timeout=120):
    require(0 < timeout <= 300)
    environment = {key: value for key, value in os.environ.items() if key in
                   {'SystemRoot', 'WINDIR', 'SYSTEMDRIVE', 'TEMP', 'TMP', 'LANG', 'LC_ALL'}}
    environment['NODE_OPTIONS'] = ''
    environment['NODE_NO_WARNINGS'] = '1'
    process = subprocess.Popen(arguments, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=os.name != 'nt', close_fds=True)
    output, failure = [bytearray(), bytearray()], threading.Event()
    def read(index, pipe):
        try:
            while chunk := pipe.read(4096):
                if len(output[index]) + len(chunk) > 65536:
                    failure.set()
                    return
                output[index].extend(chunk)
        except (OSError, ValueError):
            failure.set()
        finally:
            pipe.close()
    readers = [threading.Thread(target=read, args=(0, process.stdout), daemon=True),
               threading.Thread(target=read, args=(1, process.stderr), daemon=True)]
    for reader in readers:
        reader.start()
    try:
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            require(not failure.is_set() and time.monotonic() < deadline,
                    'Independent verifier did not complete within its bound')
            check()
            time.sleep(0.05)
        for reader in readers:
            reader.join(timeout=2)
        require(not failure.is_set() and all(not reader.is_alive() for reader in readers) and process.returncode == 0,
                'Independent authority rejected release')
        check()
        return bytes(output[0])
    finally:
        if os.name != 'nt' and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        elif process.poll() is None:
            process.kill()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        for reader in readers:
            reader.join(timeout=1)
        for data in output:
            data[:] = b'\0' * len(data)


class Bootstrap:
    def __init__(self, candidate):
        self.held = []
        self.candidate = Path(candidate).absolute()
        self.helper = None
        try:
            path = _absolute(os.environ['KI_WORKBENCH_BOOTSTRAP_ANCHOR_FILE'])
            digest = os.environ['KI_WORKBENCH_BOOTSTRAP_ANCHOR_SHA256']
            require(re.fullmatch(r'[a-f0-9]{64}', digest))
            anchor = self.hold(path, maximum=1024 * 1024)
            require(anchor.record['sha256'] == digest)
            self.anchor = _json(anchor.read(1024 * 1024), 1024 * 1024, exact=True)
            require(set(self.anchor) == {'schema','version','installationId','ownerId','node','entry',
                                        'client','modules','authoritySelection'} and
                    self.anchor['schema'] == ANCHOR_SCHEMA and self.anchor['version'] == 1 and
                    isinstance(self.anchor['modules'], list) and 1 <= len(self.anchor['modules']) <= 64)
            paths = set()
            for record in [self.anchor['node'], self.anchor['entry'], self.anchor['client'], *self.anchor['modules']]:
                require(set(record) == {'path','bytes','sha256','sha512'} and
                        isinstance(record['bytes'], int) and not isinstance(record['bytes'], bool) and
                        0 < record['bytes'] <= MAX_FILE and re.fullmatch(r'[a-f0-9]{64}', record['sha256']) and
                        re.fullmatch(r'[a-f0-9]{128}', record['sha512']) and record['path'] not in paths)
                paths.add(record['path'])
                self.hold(record['path'], expected=record)
            selected = self.anchor['authoritySelection']
            require(set(selected) == {'path','sha256','sha512'} and
                    re.fullmatch(r'[a-f0-9]{64}', selected['sha256']) and
                    re.fullmatch(r'[a-f0-9]{128}', selected['sha512']))
            selection = self.hold(selected['path'], maximum=4 * 1024 * 1024)
            require(selection.record['sha256'] == selected['sha256'] and
                    selection.record['sha512'] == selected['sha512'])
            self.selection = _json(selection.read(4 * 1024 * 1024), 4 * 1024 * 1024, exact=True)
            require(Path(self.anchor['entry']['path']).name == 'pq-entry.cjs' and
                    Path(self.anchor['client']['path']).name == 'pq-client.cjs')
            if os.name == 'nt':
                custody = self.selection['bootstrap']['custody']
                candidates = [record for record in self.anchor['modules'] if record['path'] == custody['path']]
                require(len(candidates) == 1 and same_identity(candidates[0], custody))
                self.helper = candidates[0]['path']
                require(Path(self.helper).name == 'ki-meta-custody.exe')
                for file in self.held:
                    _run([self.helper, 'custody', 'verify-file', str(file.path)],
                         cwd=str(Path(self.helper).parent), check=self.check, timeout=30)
            self.check()
        except BaseException:
            self.close()
            raise

    def hold(self, path, **options):
        file = Held(path, candidate=self.candidate, **options)
        self.held.append(file)
        return file

    def check(self):
        for file in self.held:
            file.check()

    def verify(self, release, checkpoint, inventory_set, artifacts):
        arguments = [self.anchor['node']['path'], self.anchor['entry']['path'], 'verify-release',
                     '--selection', self.anchor['authoritySelection']['path'],
                     '--selection-sha256', self.anchor['authoritySelection']['sha256'],
                     '--release', str(_absolute(str(release))),
                     '--checkpoint', str(_absolute(str(checkpoint))),
                     '--inventory-set', str(_absolute(str(inventory_set))),
                     '--artifacts', str(_absolute(str(artifacts)))]
        result = _json(_run(arguments, cwd=str(Path(self.anchor['entry']['path']).parent), check=self.check), 65536)
        actual = identity(release)
        require(result.get('verified') is True and result.get('product') == 'metadata' and
                result.get('packetSha256') == actual['sha256'] and result.get('packetSha512') == actual['sha512'])
        return result

    def close(self):
        failures = []
        for file in reversed(self.held):
            try:
                file.close()
            except Exception as error:
                failures.append(error)
        self.held.clear()
        if failures:
            raise ValueError('Protected bootstrap cleanup failed')

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _release_payload(path):
    selected = identity(path, maximum=1024 * 1024)
    with Path(path).open('rb') as source:
        data = source.read(1024 * 1024 + 1)
    require(len(data) == selected['bytes'] and hashlib.sha256(data).hexdigest() == selected['sha256'] and
            hashlib.sha512(data).hexdigest() == selected['sha512'])
    envelope = _json(data, 1024 * 1024, exact=True)
    require(set(envelope) == {'schemaVersion','payload','signatures'} and envelope['schemaVersion'] == 2)
    encoded = envelope['payload']
    require(isinstance(encoded, str) and len(encoded) <= 256000)
    decoded = base64.b64decode(encoded, validate=True)
    require(base64.b64encode(decoded).decode('ascii') == encoded)
    payload = _json(decoded, 192000, exact=True)
    require(set(payload) == RELEASE_KEYS and set(envelope['signatures']) == set(SIDECARS))
    signatures = {}
    for role, (_, size) in SIDECARS.items():
        encoded = envelope['signatures'][role]
        require(isinstance(encoded, str) and len(encoded) <= 8192)
        data = base64.b64decode(encoded, validate=True)
        require(len(data) == size and base64.b64encode(data).decode('ascii') == encoded)
        signatures[role] = data
    return payload, signatures


def bind_request(directory, payload):
    request = read_json(Path(directory) / 'PQC_RELEASE_REQUEST.json')
    require(set(request) == {'schema','schemaVersion','payload'} and
            request['schema'] == 'ki.metadata.release-request.v1' and request['schemaVersion'] == 1 and
            set(request['payload']) == IMMUTABLE_KEYS)
    require(canonical({key: payload[key] for key in IMMUTABLE_KEYS}) == canonical(request['payload']),
            'Approval does not cover this exact candidate')


def _publish_exact(destination, data):
    destination = Path(destination)
    require(len(data) <= 1024 * 1024)
    if destination.exists():
        require(not destination.is_symlink() and destination.read_bytes() == data, 'Conflicting retained approval')
        return
    with destination.open('xb') as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def attach(root, directory, release, checkpoint):
    root, directory = Path(root).absolute(), Path(directory).absolute()
    release, checkpoint = _absolute(str(release)), _absolute(str(checkpoint))
    selected_release = identity(release, maximum=1024 * 1024)
    selected_root = identity(checkpoint, maximum=256 * 1024)
    payload, signatures = _release_payload(release)
    bind_request(directory, payload)
    with Bootstrap(root) as bootstrap:
        approved = bootstrap.verify(release, checkpoint, directory / 'PQC_RUNTIME_INVENTORY.json', directory)
        require(approved['version'] == payload['version'] and approved['releaseEpoch'] == payload['releaseEpoch'])
        require(same_identity(identity(release), selected_release) and same_identity(identity(checkpoint), selected_root))
        for source, name, expected in [(release, 'PQC_RELEASE.json', selected_release),
                                       (checkpoint, 'PQC_RELEASE_ROOT.json', selected_root)]:
            destination = directory / name
            if destination.exists():
                require(same_identity(identity(destination), expected), 'Conflicting retained approval')
            else:
                copy_bound(source, destination, expected)
        for role, (name, _) in SIDECARS.items():
            _publish_exact(directory / name, signatures[role])
        bootstrap.check()
    return payload


def verify_publish(root, directory):
    root, directory = Path(root).absolute(), Path(directory).absolute()
    release, checkpoint = directory / 'PQC_RELEASE.json', directory / 'PQC_RELEASE_ROOT.json'
    identity(release, maximum=1024 * 1024)
    identity(checkpoint, maximum=256 * 1024)
    payload, signatures = _release_payload(release)
    bind_request(directory, payload)
    for role, (name, size) in SIDECARS.items():
        actual = identity(directory / name, maximum=size)
        require(actual['bytes'] == size and (directory / name).read_bytes() == signatures[role])
    with Bootstrap(root) as bootstrap:
        result = bootstrap.verify(release, checkpoint, directory / 'PQC_RUNTIME_INVENTORY.json', directory)
        require(result['version'] == payload['version'] and result['releaseEpoch'] == payload['releaseEpoch'])
    return payload
