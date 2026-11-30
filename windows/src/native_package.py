"""Build a deployment-specific package in the containerized native toolchain."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from assemble_native_package import LICENSES, assemble
from client_package import ORIGINAL_SHA, SLOTS, NAT_SLOTS, CONTENT_SLOT, endpoint_bytes, hostname_bytes
from embed_pe import compose


def build(original_path, payload_path, configuration, host, game_port, output, memory_launch=False):
    original = Path(original_path).read_bytes()
    digest = lambda data: hashlib.sha256(data).hexdigest()
    if digest(original) != ORIGINAL_SHA:
        raise ValueError('Expected the original owned Windows executable, build 3280710.')
    patched = bytearray(original)
    url = f'https://{host}:{game_port}/api/'
    for offset, before in SLOTS:
        if original[offset:offset+len(before)] != before: raise ValueError('Unexpected URL slot.')
        patched[offset:offset+len(before)] = endpoint_bytes(url, len(before))
    for offset, before in NAT_SLOTS:
        patched[offset:offset+len(before)] = hostname_bytes(host, len(before))
    offset, before = CONTENT_SLOT
    patched[offset:offset+len(before)] = (url + 'live/').encode().ljust(len(before), b'\0')
    contract = json.loads((Path(__file__).resolve().parent / 'bot_name_filter.json').read_text())
    offset = contract['offset']
    replacement = bytes.fromhex(contract['replacement'])
    if original[offset:offset+len(replacement)].hex() != contract['original']:
        raise ValueError('Unexpected bot-name filter.')
    patched[offset:offset+len(replacement)] = replacement
    payload = Path(payload_path).read_bytes()
    target, receipt = compose(bytes(patched), payload, digest(patched), digest(payload), 'av_native_game_install')
    notices = {
        'OpenSSL-LICENSE.txt': Path('/out/OpenSSL-LICENSE.txt').read_bytes(),
        'curl-LICENSE.txt': Path('/out/curl-LICENSE.txt').read_bytes(),
        'MinGW-w64-NOTICES.txt': Path('/usr/share/doc/mingw-w64-common/copyright').read_bytes(),
        'GCC-RUNTIME-NOTICES.txt': Path('/usr/share/doc/gcc-12-base/copyright').read_bytes(),
        'GPL-3.txt': Path('/usr/share/common-licenses/GPL-3').read_bytes(),
    }
    assert set(notices) == set(LICENSES)
    package, manifest = assemble(original, target, digest(target), Path(configuration).read_bytes(), notices, memory_launch)
    output = Path(output)
    output.mkdir(exist_ok=True)
    (output / ('native-image.bin' if memory_launch else 'Awesomenauts.exe')).write_bytes(target)
    (output / 'authenticated.zip').write_bytes(package)
    (output / 'receipt.json').write_text(json.dumps({'targetSha256': digest(target),
        'packageSha256': digest(package), 'manifest': manifest, 'embedded': receipt}, indent=2) + '\n')


if __name__ == '__main__':
    if len(sys.argv) not in (7, 8) or len(sys.argv)==8 and sys.argv[7]!='--memory-launch':
        raise SystemExit('Expected original payload configuration host port output [--memory-launch]')
    build(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6], len(sys.argv)==8)
