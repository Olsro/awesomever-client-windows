"""Read-only preflight for versioned Windows distributions.

The manifest describes a trusted operator's package; it is not a code signing
root. Normalizing its declared HTTPS/NAT slots must still recover the pinned original game.
"""
from __future__ import annotations
from dataclasses import dataclass
import base64
import hashlib
import json
from pathlib import Path
import re
import ssl

ORIGINAL_SHA = 'dd3648fe99ee2853ea90729c10c1867288e4ceca2314d07d9342d54d98237b9b'
SLOTS = (
    (0xb60228, b'https://ronimouserdatagalactronlive2.cloudapp.net:443/api/\0'),
    (0xb603b4, b'https://ronimoroomsgalactronlive2.cloudapp.net:444/api/\0'),
)
NAT_SLOTS = ((0xb4cc0c, b'ronimonatpunchervm.eastus.cloudapp.azure.com\0'),
             (0xb4cbe8, b'natvmss.eastus.cloudapp.azure.com\0'))
CONTENT_SLOT = (0xb60400, b'https://ronimo.blob.core.windows.net/awesomenauts-live-content/\0')
NETWORK_BASE_PROFILE = 'windows-3280710-network-endpoints-v1'
NETWORK_PROFILE = 'windows-3280710-steam-session-v3'
FILES = {'Awesomenauts.exe.bps', 'certificates/server-ca.pem', 'Start-Awesomever.ps1', 'INSTALL.txt'}
AUTH_PROFILE = 'windows-3280710-steam-session-v1'
LADDER_PROFILE = 'windows-3280710-steam-session-v2'
LADDER_STARTER = 'runtime/native/av-ladder-start.exe'
LADDER_DLL = 'runtime/native/awesomever_ladder_startup.dll'
LADDER_REQUIRED = {LADDER_STARTER, LADDER_DLL, 'runtime/native/OpenSSL-LICENSE.txt', 'runtime/native/curl-LICENSE.txt'}
CONTROLLER = 'runtime/awesomever-session/awesomever-session.exe'
COLLECTOR = 'runtime/native/av-steam-session-probe.exe'
STARTER = 'runtime/native/av-tls-client-start.exe'
NATIVE_DLL = 'runtime/native/awesomever_native_tls.dll'
RUNTIME_REQUIRED = {CONTROLLER, COLLECTOR, STARTER, NATIVE_DLL,
                    'runtime/awesomever-session/_internal/python313.dll',
                    'runtime/awesomever-session/_internal/base_library.zip'}
MAX_RUNTIME = 64 * 1024 * 1024


@dataclass(frozen=True)
class PackageLadder:
    endpoint: str
    pin: str
    starter: Path
    adapter: Path
    starter_sha256: str
    adapter_sha256: str


@dataclass(frozen=True)
class PackageAuthentication:
    endpoint: str
    controller: Path
    collector: Path
    collector_sha256: str
    starter: Path
    ladder: PackageLadder | None = None


def runtime_path(name):
    if not isinstance(name, str) or len(name) > 220:
        return False
    parts = name.split('/')
    for part in parts:
        if (not re.fullmatch(r'[A-Za-z0-9_.+-]+', part) or part in ('.', '..') or part.endswith('.') or
                re.fullmatch(r'(?i)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?', part)):
            return False
    return (name in {CONTROLLER, COLLECTOR, STARTER, NATIVE_DLL} | LADDER_REQUIRED or
            name.startswith('runtime/awesomever-session/_internal/') or
            name.startswith('runtime/awesomever-session/THIRD-PARTY-LICENSES/'))


def ladder_endpoint(endpoint, pin):
    if not isinstance(endpoint, str) or not endpoint.startswith('https://') or endpoint.endswith('/'):
        raise ValueError('Invalid private ladder endpoint')
    endpoint_bytes(endpoint + '/api/', 512)
    if not isinstance(pin, str) or not re.fullmatch(r'sha256//[A-Za-z0-9+/]{43}=', pin):
        raise ValueError('Invalid private ladder server pin')
    raw = base64.b64decode(pin[8:], validate=True)
    if len(raw) != 32 or base64.b64encode(raw).decode('ascii') != pin[8:]:
        raise ValueError('Invalid private ladder server pin')


def bootstrap_endpoint(value):
    suffix = '/api/v1/steam/bootstrap'
    if not isinstance(value, str) or not value.endswith(suffix):
        raise ValueError('Invalid package bootstrap endpoint')
    endpoint_bytes(value[:-len(suffix)] + '/api/', 512)
    return value



@dataclass(frozen=True)
class PackageIdentity:
    target_sha256: str
    ca: Path
    authentication: PackageAuthentication | None = None


def bounded(path, maximum):
    with path.open('rb') as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError('Package file exceeds bounds')
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate manifest key')
        result[key] = value
    return result


def endpoint_bytes(value, capacity):
    if not isinstance(value, str):
        raise ValueError('Invalid package endpoint')
    match = re.fullmatch(r'https://([a-z0-9.-]+):([0-9]{1,5})/api/', value)
    if not match or not 1 <= int(match[2]) <= 65535:
        raise ValueError('Invalid package endpoint')
    host = match[1]
    for label in host.split('.'):
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label):
            raise ValueError('Invalid package hostname')
    if re.fullmatch(r'[0-9.]+', host):
        parts = host.split('.')
        if (len(parts) != 4 or any(len(p) > 3 or int(p) > 255 or
                (len(p) > 1 and p[0] == '0') for p in parts) or
                host == '0.0.0.0' or int(parts[0]) >= 224):
            raise ValueError('Invalid package IPv4 address')
    raw = value.encode('ascii')
    if len(raw) >= capacity:
        raise ValueError('Package endpoint exceeds game slot')
    return raw.ljust(capacity, b'\0')


def hostname_bytes(value, capacity):
    endpoint_bytes('https://' + value + ':61111/api/' if isinstance(value, str) else None, 512)
    raw = value.encode('ascii')
    if len(raw) >= capacity:
        raise ValueError('Package NAT hostname exceeds game slot')
    return raw.ljust(capacity, b'\0')


def validate_package(manifest_path, game_directory, ca_path):
    """Verify before SDK collection. The native starter rechecks/locks the image."""
    manifest_path = manifest_path.resolve(strict=True)
    root = manifest_path.parent
    game_directory = game_directory.resolve(strict=True)
    if any(part.lower() == 'steamapps' for part in game_directory.parts):
        raise ValueError('Use an independent game copy outside steamapps')
    manifest = json.loads(bounded(manifest_path, 128 * 1024), object_pairs_hook=unique_object)
    if (not isinstance(manifest, dict) or type(manifest.get('schemaVersion')) is not int or
            (manifest['schemaVersion'], manifest.get('profile')) not in
            {(1, 'windows-3280710-endpoints-only'), (1, NETWORK_BASE_PROFILE),
             (2, AUTH_PROFILE), (3, LADDER_PROFILE), (4, NETWORK_PROFILE)} or
            manifest.get('platform') != 'windows-x86' or manifest.get('build') != '3280710'):
        raise ValueError('Unrecognized distribution profile')
    patches = manifest.get('patches')
    if not isinstance(patches, list) or len(patches) != 1 or not isinstance(patches[0], dict):
        raise ValueError('Expected one game patch')
    patch = patches[0]
    if (patch.get('target') != 'Awesomenauts.exe' or patch.get('path') != 'Awesomenauts.exe.bps' or
            patch.get('format') != 'BPS' or patch.get('sourceSha256') != ORIGINAL_SHA or
            not isinstance(patch.get('targetSha256'), str) or
            not re.fullmatch('[0-9a-f]{64}', patch['targetSha256'])):
        raise ValueError('Unrecognized game patch')
    files = manifest.get('files')
    authenticated = manifest['schemaVersion'] in (2, 3, 4)
    ladder_enabled = manifest['schemaVersion'] in (3, 4)
    network = manifest['profile'] in (NETWORK_BASE_PROFILE, NETWORK_PROFILE)
    required = RUNTIME_REQUIRED | (LADDER_REQUIRED if ladder_enabled else set())
    if not isinstance(files, dict) or not 4 <= len(files) <= 256:
        raise ValueError('Unexpected package files')
    if authenticated:
        runtime = set(files) - FILES
        if (not FILES.issubset(files) or not required.issubset(runtime) or
                (not ladder_enabled and bool(runtime & LADDER_REQUIRED)) or
                not all(runtime_path(name) for name in runtime) or
                len({name.lower() for name in files}) != len(files)):
            raise ValueError('Unexpected runtime files')
        runtime_root = root / 'runtime'
        if runtime_root.is_symlink() or getattr(runtime_root, 'is_junction', lambda: False)():
            raise ValueError('Runtime links are not supported')
        actual = set()
        for path in (root / 'runtime').rglob('*'):
            if path.is_symlink() or getattr(path, 'is_junction', lambda: False)():
                raise ValueError('Runtime links are not supported')
            if path.is_file(): actual.add(path.relative_to(root).as_posix())
        if actual != runtime:
            raise ValueError('Runtime inventory differs from package')
    elif set(files) != FILES or 'authentication' in manifest:
        raise ValueError('Unexpected package files or authentication')
    trust = manifest.get('trust')
    if not isinstance(trust, dict) or trust.get('path') != 'certificates/server-ca.pem':
        raise ValueError('Unexpected certificate path')
    ca = (root / 'certificates/server-ca.pem').resolve(strict=True)
    if ca_path.resolve(strict=True) != ca:
        raise ValueError('Configured CA differs from package trust')
    contents = {}
    total = 0
    for name, record in files.items():
        path = (root / name).resolve(strict=True)
        if not path.is_relative_to(root):
            raise ValueError('Package file escapes its directory')
        if (not isinstance(record, dict) or type(record.get('size')) is not int or
                not (0 if name.startswith('runtime/') and name not in required else 1) <= record['size'] <=
                (32 * 1024 * 1024 if name.startswith('runtime/') else 1024 * 1024)):
            raise ValueError('Invalid package file size')
        total += record['size']
        if total > MAX_RUNTIME: raise ValueError('Package exceeds total bounds')
        data = bounded(path, record['size'])
        if len(data) != record['size'] or digest(data) != record.get('sha256'):
            raise ValueError('Package file integrity mismatch')
        if not name.startswith('runtime/'): contents[name] = data
    if trust.get('sha256') != digest(contents['certificates/server-ca.pem']):
        raise ValueError('Package CA integrity mismatch')
    pem = contents['certificates/server-ca.pem']
    public_only = re.fullmatch(rb'\s*(?:-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+\s+-----END CERTIFICATE-----\s*)+', pem)
    if not public_only:
        raise ValueError('Package trust must contain only public certificates')
    ssl.create_default_context(cadata=pem.decode('ascii'))
    data = bounded(game_directory / 'Awesomenauts.exe', 64 * 1024 * 1024)
    if (type(patch.get('sourceSize')) is not int or type(patch.get('targetSize')) is not int or
            patch['sourceSize'] != len(data) or patch['targetSize'] != len(data) or
            digest(data) != patch['targetSha256']):
        raise ValueError('Installed game differs from package')
    endpoints = manifest.get('endpoints')
    if not isinstance(endpoints, dict) or set(endpoints) != ({'userdata', 'rooms'} | ({'natPunch'} if network else set())):
        raise ValueError('Invalid package endpoints')
    expected_changes = []
    normalized = bytearray(data)
    for name, (offset, original) in zip(('userdata', 'rooms'), SLOTS):
        replacement = endpoint_bytes(endpoints[name], len(original))
        if data[offset:offset + len(original)] != replacement:
            raise ValueError('Installed game endpoint differs from manifest')
        expected_changes.append({'offset': offset, 'length': len(original), 'url': endpoints[name]})
        normalized[offset:offset + len(original)] = original
    if network:
        for offset, original in NAT_SLOTS:
            replacement = hostname_bytes(endpoints['natPunch'], len(original))
            if data[offset:offset + len(original)] != replacement:
                raise ValueError('Installed NAT endpoint differs from manifest')
            expected_changes.append({'offset': offset, 'length': len(original), 'hostname': endpoints['natPunch']})
            normalized[offset:offset + len(original)] = original
    if patch.get('replacements') != expected_changes or digest(normalized) != ORIGINAL_SHA:
        raise ValueError('Game contains changes outside the supported endpoint slots')
    if bounded(game_directory / 'steam_appid.txt', 32).strip() != b'204300':
        raise ValueError('Expected Steam App ID 204300')
    authentication = None
    if authenticated:
        auth = manifest.get('authentication')
        if (not isinstance(auth, dict) or set(auth) != ({'bootstrapEndpoint', 'controller', 'collector', 'starter'} | ({'ladder'} if ladder_enabled else set())) or
                auth['controller'] != CONTROLLER or auth['collector'] != COLLECTOR or auth['starter'] != STARTER):
            raise ValueError('Invalid package authentication contract')
        ladder = None
        if ladder_enabled:
            config = auth['ladder']
            if (not isinstance(config, dict) or set(config) != {'endpoint', 'publicKeyPin', 'starter', 'adapter'} or
                    config['endpoint'] != endpoints['userdata'][:-5] or
                    config['starter'] != LADDER_STARTER or config['adapter'] != LADDER_DLL):
                raise ValueError('Invalid package ladder contract')
            ladder_endpoint(config['endpoint'], config['publicKeyPin'])
            ladder = PackageLadder(config['endpoint'], config['publicKeyPin'], root / LADDER_STARTER,
                                   root / LADDER_DLL, files[LADDER_STARTER]['sha256'], files[LADDER_DLL]['sha256'])
        authentication = PackageAuthentication(bootstrap_endpoint(auth['bootstrapEndpoint']),
            root / CONTROLLER, root / COLLECTOR, files[COLLECTOR]['sha256'], root / STARTER, ladder)
    return PackageIdentity(patch['targetSha256'], ca, authentication)


def bind_package_launch(args, identity):
    """A package chooses its authority/components; CLI overrides may not split them."""
    auth = identity.authentication if identity else None
    if auth is None: return
    for name, expected in [('collector', auth.collector), ('starter', auth.starter)]:
        supplied = getattr(args, name)
        if supplied is not None and supplied.resolve(strict=True) != expected.resolve(strict=True):
            raise ValueError('Launch component differs from package')
        setattr(args, name, expected)
    for name, expected in [('endpoint', auth.endpoint), ('collector_sha256', auth.collector_sha256)]:
        supplied = getattr(args, name)
        if supplied is not None and supplied != expected:
            raise ValueError('Launch configuration differs from package')
        setattr(args, name, expected)

