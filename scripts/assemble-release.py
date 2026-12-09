"""Assemble immutable final bytes and attach independently approved KI release authority."""
from pathlib import Path
import argparse
import hashlib
import os
import re
import subprocess
from pqc_release import (PRODUCT, PACKAGE, APP_ID, MAX_JSON, require, canonical, read_json,
                         identity, same_identity, copy_bound, write_json, source_inputs, lockfiles)
from pqc_release_intake import attach, verify_publish

ROOT = Path(__file__).resolve().parents[1]
CHECKSUMS = {'SHA256SUMS.txt', 'SHA512SUMS.txt'}


def _name(value):
    require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,255}', value))
    return value


def _metadata(directory, record, *, maximum=MAX_JSON):
    require(set(record) in ({'fileName','bytes','sha256','sha512'},
                            {'platform','fileName','bytes','sha256','sha512'}))
    actual = identity(directory / _name(record['fileName']), maximum=maximum)
    require(same_identity(actual, record), 'Changed final metadata bytes')
    return actual


def _sums(directory):
    files = sorted((path for path in directory.iterdir() if path.name not in CHECKSUMS),
                   key=lambda path: path.name.encode('utf-8'))
    require(0 < len(files) <= 64 and all(path.is_file() and not path.is_symlink() for path in files))
    records = [identity(path) for path in files]
    return {name: ''.join(f"{row[algorithm]}  {row['fileName']}\n" for row in records).encode('ascii')
            for name, algorithm in [('SHA256SUMS.txt','sha256'), ('SHA512SUMS.txt','sha512')]}


def write_sums(directory):
    for name, data in _sums(directory).items():
        target = directory / name
        if target.exists():
            require(target.is_file() and not target.is_symlink())
        temporary = directory / ('.' + name + '.pending')
        require(not temporary.exists(), 'Retained checksum publication requires reconciliation')
        try:
            with temporary.open('xb') as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)


def check_sums(directory):
    for name, data in _sums(directory).items():
        file = directory / name
        require(identity(file, maximum=65536)['bytes'] == len(data) and file.read_bytes() == data,
                'Published checksum list differs from final candidate')


def assemble(root, commit):
    package = read_json(root / 'package.json')
    version = package['version']
    require(package['name'] == PACKAGE and package['build']['appId'] == APP_ID and
            package['productName'] == 'KI Metadata Workbench' and
            re.fullmatch(r'\d+\.\d+\.\d+', version) and re.fullmatch(r'[a-f0-9]{40}', commit))
    prefix = f'KI-Metadata-Workbench-{version}'
    expected = {
        'windows': {
            f'{prefix}-Windows-x64-Portable.exe': ('portable','portable'),
            f'{prefix}-Windows-x64-Setup.exe': ('nsis','nsis'),
            f'{prefix}-Source.zip': ('source','zip'),
        },
        'linux': {
            f'{prefix}-Linux-x64.AppImage': ('appimage','appimage'),
            f'{prefix}-Linux-x64.deb': ('deb','deb'),
        },
    }
    expected_inventories = {
        'windows': {'PQC_RUNTIME_INVENTORY-win32-portable-x64.json',
                    'PQC_RUNTIME_INVENTORY-win32-nsis-x64.json'},
        'linux': {'PQC_RUNTIME_INVENTORY-linux-appimage-x64.json',
                  'PQC_RUNTIME_INVENTORY-linux-deb-x64.json'},
    }
    current_inputs, current_locks = source_inputs(root), lockfiles(root)
    verified, packages, inventories, evidence, platforms = [], [], [], [], {}
    names = set()
    def retain(file, record):
        require(file.name not in names, 'Duplicate release filename')
        names.add(file.name)
        require(same_identity(identity(file), record), 'Changed candidate file')
        verified.append((file, record))
    for platform, required in expected.items():
        directory = root / 'release/qualified' / platform
        provenance_name = f'BUILD_PROVENANCE-{platform}-x64.json'
        provenance_file = directory / provenance_name
        provenance_identity = identity(provenance_file, maximum=MAX_JSON)
        provenance = read_json(provenance_file)
        native_platform = 'win32' if platform == 'windows' else 'linux'
        require(provenance['version'] == version and provenance['commit'] == commit and
                provenance['platform'] == native_platform and provenance['arch'] == 'x64' and
                provenance['unsigned'] is True and
                provenance['repository'] == os.environ['GITHUB_REPOSITORY'],
                'Platform source or product identity differs')
        require(canonical(provenance['source_inputs']) == canonical(current_inputs) and
                canonical(provenance['lockfiles']) == canonical(current_locks),
                'Platform build inputs differ from publishing source')
        require(provenance['runtime_dependencies'] == {
            'electron':package['devDependencies']['electron'],
            'electron_builder':package['devDependencies']['electron-builder']})
        artifacts = provenance['artifacts']
        require(isinstance(artifacts, list) and len(artifacts) == len(required) and
                {row['filename'] for row in artifacts} == set(required),
                'Incomplete or unexpected platform downloads')
        for artifact in artifacts:
            name = _name(artifact['filename'])
            file = directory / name
            actual = identity(file)
            require(same_identity(actual, artifact))
            package_id, format_name = required[name]
            packages.append({'id':package_id, 'format':format_name, **actual})
            retain(file, actual)
        rows = provenance['runtime_inventories']
        require(isinstance(rows, list) and len(rows) == 2 and
                {row['fileName'] for row in rows} == expected_inventories[platform])
        for row in rows:
            require(row['platform'] == native_platform)
            actual = _metadata(directory, row)
            inventory_bytes = (directory / row['fileName']).read_bytes()
            inventory = read_json(directory / row['fileName'])
            require(canonical(inventory) == inventory_bytes and
                    inventory['schema'] == 'ki.metadata.runtime-inventory.v1' and inventory['schemaVersion'] == 1 and
                    inventory['product'] == PRODUCT and inventory['packageName'] == PACKAGE and
                    inventory['appId'] == APP_ID and inventory['version'] == version and
                    inventory['platform'] == native_platform and inventory['architecture'] == 'x64')
            inventories.append({'platform':native_platform, **actual})
            retain(directory / row['fileName'], actual)
        records = provenance['evidence']
        require(isinstance(records, list) and len(records) == 1 and
                records[0]['fileName'] == 'PQC_EVIDENCE-' + native_platform + '-x64.json')
        for row in records:
            actual = _metadata(directory, row)
            evidence.append(actual)
            retain(directory / row['fileName'], actual)
        retain(provenance_file, provenance_identity)
        evidence.append(provenance_identity)
        platforms[platform] = {
            'provenance':provenance_identity, 'run_url':provenance['run_url'],
            'native_core_sha256':provenance['native_core_sha256'],
            'native_core_sha512':provenance['native_core_sha512'],
            'installed_executable':provenance['installed_executable'],
            'vendor_identity':provenance['vendor_identity'],
            'runtime_dependencies':provenance['runtime_dependencies'],
        }
    require(len(packages) == 5 and len(inventories) == 4 and len(evidence) == 4)
    destination = root / 'release/publish'
    destination.mkdir(parents=True, exist_ok=True)
    require(not destination.is_symlink() and not list(destination.iterdir()),
            'Refusing to mix release candidates')
    for file, record in verified:
        copy_bound(file, destination / file.name, record)
    inventories.sort(key=lambda row: row['fileName'].encode('utf-8'))
    packages.sort(key=lambda row: row['id'])
    evidence.sort(key=lambda row: row['fileName'].encode('utf-8'))
    inventory_identity = write_json(destination / 'PQC_RUNTIME_INVENTORY.json', {
        'schema':'ki.metadata.runtime-inventory-set.v1', 'schemaVersion':1,
        'product':PRODUCT, 'packageName':PACKAGE, 'appId':APP_ID, 'version':version,
        'architecture':'x64', 'inventories':inventories,
    })
    provenance_identity = write_json(destination / 'BUILD_PROVENANCE.json', {
        'schema':'industries.kuykendall.metadata.github-release', 'schema_version':1,
        'version':version, 'commit':commit, 'repository':os.environ['GITHUB_REPOSITORY'],
        'prerelease':True, 'unsigned':True, 'windows_authenticode':'unsigned',
        'pqc_publisher_approval':'separate-owner-approval-required',
        'platforms':platforms, 'artifacts':packages, 'source_inputs':current_inputs,
        'lockfiles':current_locks, 'runtime_inventory':inventory_identity, 'evidence':evidence,
    })
    immutable = {
        'schemaVersion':1, 'product':PRODUCT, 'packageName':PACKAGE, 'appId':APP_ID,
        'productName':package['productName'], 'version':version, 'platform':'multi', 'architecture':'x64',
        'source':{'revision':commit, 'lockfiles':current_locks}, 'packages':packages,
        'runtimeInventory':inventory_identity, 'provenance':provenance_identity, 'evidence':evidence,
    }
    write_json(destination / 'PQC_RELEASE_REQUEST.json', {
        'schema':'ki.metadata.release-request.v1', 'schemaVersion':1, 'payload':immutable,
    })
    write_sums(destination)
    print(f'Assembled {version} from {commit}; detached publisher and offline-root approval is required.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--attach', nargs=2, metavar=('PQC_RELEASE','PQC_RELEASE_ROOT'))
    mode.add_argument('--verify-publish', action='store_true')
    parser.add_argument('--directory', type=Path)
    arguments = parser.parse_args()
    directory = (arguments.directory or ROOT / 'release/publish').absolute()
    if arguments.attach:
        release, checkpoint = [Path(path).absolute() for path in arguments.attach]
        payload = attach(ROOT, directory, release, checkpoint)
        write_sums(directory)
        check_sums(directory)
        print(f"Attached current dual publisher and independent root approval for {payload['version']}.")
    elif arguments.verify_publish:
        payload = verify_publish(ROOT, directory)
        check_sums(directory)
        require(payload['source']['revision'] == os.environ['GITHUB_SHA'],
                'Approved source differs from publishing workflow')
        print(f"Current release authority accepted {payload['version']} at epoch {payload['releaseEpoch']}.")
    else:
        require(arguments.directory is None, 'Assembly uses the existing release/publish location')
        commit = subprocess.check_output(['git','rev-parse','HEAD'], cwd=ROOT, text=True).strip()
        require(commit == os.environ['GITHUB_SHA'],
                'Publishing checkout differs from the qualified workflow commit')
        assemble(ROOT, commit)


if __name__ == '__main__':
    main()
