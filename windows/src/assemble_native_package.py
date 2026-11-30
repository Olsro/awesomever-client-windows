"""Assemble the manual direct-game package from an operator-pinned native build.

Contains one BPS, public metadata, instructions and third-party notices. It
contains no original game, DLL, controller, launcher or private credential.
Publish only with a schema 5 server/updater after the deployment's complete
build has passed acceptance. Embedded string checks catch mismatched
build configuration; they are not a replacement for the trusted target hash.

Plain English about the package files: manifest.json is the machine-readable
table of contents — schemaVersion (5 = direct game, 6 = memory launch), the
compatibility profile, the public server addresses, the pinned certificate
authority and bootstrap key, and the SHA-256 of every file in the package.
SHA256SUMS lists the same fingerprints so any player can verify the whole
download at once. INSTALL.txt is the human instruction sheet with the exact
checksums of the original, the patched file and the patch. Zip entry
timestamps are fixed on purpose: two builds of the same commit and the same
configuration produce the identical archive, byte for byte.
"""
import argparse
import base64
import io
import json
from pathlib import Path
import re
import ssl
import zipfile

from build_native_patch import bounded, create, digest
from client_package import bootstrap_endpoint, ladder_endpoint

PROFILE = 'windows-3280710-native-game-v1'
MEMORY_PROFILE = 'windows-3280710-native-memory-v1'
LICENSES = ('OpenSSL-LICENSE.txt', 'curl-LICENSE.txt', 'MinGW-w64-NOTICES.txt', 'GCC-RUNTIME-NOTICES.txt', 'GPL-3.txt')
CONFIGURATION = {'AV_GAME_BOOTSTRAP_ORIGIN', 'AV_GAME_LADDER_ORIGIN', 'AV_GAME_SERVER_AUTHORITY', 'AV_GAME_SERVER_PIN'}


def configuration(header, target, network):
    if not 0 < len(header) <= 32768:
        raise ValueError('Invalid public configuration size')
    values = {}
    for line in header.decode('ascii').splitlines():
        if not line.strip() or line == '/* Generated public configuration. Contains no private credentials. */':
            continue
        match = re.fullmatch(r'#define (AV_GAME_[A-Z_]+) (".*")', line)
        if not match or match[1] not in CONFIGURATION or match[1] in values:
            raise ValueError('Expected the generated public native configuration')
        value = json.loads(match[2])
        if not isinstance(value, str) or '\0' in value or not value.isascii():
            raise ValueError('Invalid public configuration value')
        values[match[1]] = value
    if values.keys() != CONFIGURATION:
        raise ValueError('Incomplete native configuration')
    bootstrap = bootstrap_endpoint(values['AV_GAME_BOOTSTRAP_ORIGIN'] + '/api/v1/steam/bootstrap')
    origin, pin = values['AV_GAME_LADDER_ORIGIN'], values['AV_GAME_SERVER_PIN']
    ladder_endpoint(origin, pin)
    if origin + '/api/' != network['userdata']:
        raise ValueError('Native Ladder and game server origins differ')
    pem = values['AV_GAME_SERVER_AUTHORITY']
    if not 0 < len(pem) < 16384 or not re.fullmatch(
            r'(?:-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n)+', pem):
        raise ValueError('Only canonical public certificate PEM is allowed')
    # Parse certificates using the platform TLS parser, without networking.
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=pem)
    canonical = ''
    for value in re.findall(r'-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)-----END CERTIFICATE-----\n', pem):
        der = base64.b64decode(value.replace('\n', ''), validate=True)
        canonical += ssl.DER_cert_to_PEM_cert(der)
    if canonical != pem:
        raise ValueError('Expected canonical public certificate PEM')
    for value in values.values():
        if value.encode('ascii') + b'\0' not in target:
            raise ValueError('Public configuration differs from the pinned native image')
    return dict(mode='embedded', bootstrapEndpoint=bootstrap, ladderEndpoint=origin, publicKeyPin=pin), dict(
        embedded=True, sha256=digest(pem.encode('ascii')))


def instructions(receipt):
    return ('''AWESOMEVER - MANUAL WINDOWS PATCH

Keep Steam open and signed in to an account that owns Awesomenauts.

1. Use a complete, original Windows build 3280710 in a separate folder outside
   steamapps. The patch does not contain or download the original game.
2. Apply Awesomenauts.exe.bps to the original Awesomenauts.exe using a standard
   BPS patcher. The source and resulting file hashes are listed below.
3. Keep all the other original game files and folders, including Data and the
   Steam DLLs. Only Awesomenauts.exe is patched.
4. Launch the resulting Awesomenauts.exe directly, or create a normal Windows
   shortcut pointing to it with the game folder as its working directory.
   No command window, separate launcher or background companion is needed.

If Windows reports missing d3dx9_43.dll or D3DCompiler_43.dll, run the official
Microsoft DirectX installer supplied with the original game at
Data\\DirectXRedist\\DXSETUP.exe, complete its prompts, then start the game again.
Do not download individual DLL files from third-party websites.

To undo the patch, restore the original Awesomenauts.exe. Steam updates may
replace a patched executable, which is why a separate game copy is used.

Original EXE SHA-256: {sourceSha256}
Patched EXE SHA-256:  {targetSha256}
BPS patch SHA-256:    {patchSha256}

The manifest and third-party notices are package documentation. No certificate
or runtime file from this package needs to be installed next to the game.
'''.format(**receipt)).encode('utf-8')


def assemble(original, target, target_sha256, header, licenses, memory_launch=False):
    patch, receipt = create(original, target, target_sha256)
    auth, trust = configuration(header, target, receipt['endpoints'])
    if set(licenses) != set(LICENSES) or any(not 0 < len(value) <= 1024*1024 for value in licenses.values()):
        raise ValueError('Complete bounded third-party notices are required')
    help_text = instructions(receipt) if not memory_launch else (
        'AWESOMEVER - WINDOWS MEMORY LAUNCH\n\n'
        'Use Install-Awesomever.cmd, then Play Awesomever.lnk from the matching schema-6 updater.\n'
        'Keep Steam open and signed in to an account that owns Awesomenauts.\n'
        'Awesomenauts.exe on disk stays the original build 3280710. The BPS result is\n'
        'verified and loaded only in memory before that game process starts.\n'
        'Do not apply this BPS to a file or start Awesomenauts.exe directly: that\n'
        'would skip the memory launcher. No DLL is extracted or installed.\n'
        'The launcher exits after initialization; no companion process stays running.\n'
        'Windows security policy is not changed. App-control policies can still\n'
        'reject the original game, its dependencies or the PowerShell launcher.\n'
    ).encode('utf-8')
    files = {'Awesomenauts.exe.bps': patch, 'INSTALL.txt': help_text}
    files.update({'licenses/' + name: value for name, value in licenses.items()})
    patch_info = {key: receipt[key] for key in ('sourceSha256', 'targetSha256', 'sourceCrc32', 'targetCrc32', 'sourceSize', 'targetSize')}
    patch_info.update(path='Awesomenauts.exe.bps', target='Awesomenauts.exe', format='BPS')
    # Preserve the schema-5 endpoint inventory understood by existing updaters.
    # The optional live URL is derived from userdata and checked in the sealed image.
    manifest = dict(schemaVersion=5, profile=PROFILE, platform='windows-x86', build='3280710',
                    endpoints={k: v for k, v in receipt['endpoints'].items() if k != 'liveContent'}, trust=trust, authentication=auth,
                    launch=dict(path='Awesomenauts.exe', workingDirectory='game'), patches=[patch_info],
                    files={name: dict(size=len(data), sha256=digest(data)) for name, data in sorted(files.items())})
    if memory_launch:
        manifest.update(schemaVersion=6, profile=MEMORY_PROFILE)
        manifest['launch']['mode'] = 'memory-v1'
    files['manifest.json'] = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode('utf-8')
    files['SHA256SUMS'] = ''.join(digest(data) + '  ' + name + '\n' for name, data in sorted(files.items())).encode('ascii')
    if len(patch) > 32*1024*1024 or sum(map(len, files.values())) > 64*1024*1024:
        raise ValueError('Package exceeds publication size limits')
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, (2000, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, data)
    if output.tell() > 64*1024*1024:
        raise ValueError('Package archive exceeds publication size limit')
    return output.getvalue(), manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original', 'target', 'configuration', 'licenses', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--target-sha256', required=True)
    parser.add_argument('--memory-launch', action='store_true')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('Output must be a new file; inputs are never modified')
    package, manifest = assemble(bounded(args.original), bounded(args.target), args.target_sha256,
                                 bounded(args.configuration), {name: bounded(args.licenses / name) for name in LICENSES}, args.memory_launch)
    with args.output.open('xb') as stream:
        stream.write(package)
    print(json.dumps(dict(profile=manifest['profile'], sha256=digest(package), size=len(package),
                         targetSha256=manifest['patches'][0]['targetSha256'], published=False)))


if __name__ == '__main__':
    main()
