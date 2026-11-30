"""Create a single standard BPS patch for a pinned, tested direct-game build.

The original game is never distributed. The output contains only new bytes and
source-copy instructions. This is a build step, not a publication/signing root:
the complete target SHA-256 must come from the operator's accepted build. The
embedded image guard and real-game acceptance run before this step; the V2 seal
alone cannot establish authenticity. The JSON receipt is not an updater feed.

Plain English: a BPS file stores only the differences between the player's
original game file and the patched one, so it contains no game content and
can only be applied to that exact original file (the patcher checks the
source checksum). The JSON receipt written next to the patch lists, in plain
fields, the SHA-256 and CRC32 of the original file, the patched file and the
patch itself, which single file it modifies (Awesomenauts.exe, no other) and
which server addresses were found inside the patched image. Anyone can check
a published patch against this receipt field by field.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zlib

from client_package import ORIGINAL_SHA, SLOTS, NAT_SLOTS, CONTENT_SLOT, endpoint_bytes, hostname_bytes
from embed_pe import FOOTER, LIMIT, recover
from native_bps import apply, build


def digest(data):
    return hashlib.sha256(data).hexdigest()


def endpoints(host, original):
    """Recover the owned original after bounded network-address redirections."""
    normalized = bytearray(host)
    values = []
    for offset, expected in SLOTS + NAT_SLOTS:
        slot = host[offset:offset + len(expected)]
        if len(slot) != len(expected) or b'\0' not in slot:
            raise ValueError('Missing network slot')
        value = slot.split(b'\0', 1)[0].decode('ascii')
        encoded = (endpoint_bytes if len(values) < 2 else hostname_bytes)(value, len(expected))
        if slot != encoded:
            raise ValueError('Unexpected network slot padding')
        values.append(value)
        normalized[offset:offset + len(expected)] = expected
    offset, expected = CONTENT_SLOT
    slot = host[offset:offset + len(expected)]
    content = None
    if slot != expected:
        content = values[0] + 'live/'
        if len(content) >= len(expected) or slot != content.encode('ascii').ljust(len(expected), b'\0'):
            raise ValueError('Live content must use the verified userdata origin')
        normalized[offset:offset + len(expected)] = expected
    contract = json.loads(Path(__file__).with_name("bot_name_filter.json").read_text())
    at = contract["offset"]; before = bytes.fromhex(contract["original"]); after = bytes.fromhex(contract["replacement"])
    if host[at:at+len(after)] == after:
        if original[at:at+len(before)] != before: raise ValueError("Unexpected original bot filter")
        normalized[at:at+len(before)] = before
    if bytes(normalized) != original or values[2] != values[3]:
        raise ValueError('Recovered game differs from the original outside its network slots')
    result = dict(userdata=values[0], rooms=values[1], natPunch=values[2])
    if content is not None: result['liveContent'] = content
    return result


def create(original, target, target_sha256):
    if digest(original) != ORIGINAL_SHA:
        raise ValueError('Expected original Windows build 3280710')
    if not re.fullmatch('[0-9a-f]{64}', target_sha256) or digest(target) != target_sha256:
        raise ValueError('Target differs from the pinned accepted build')
    host = recover(target)
    network = endpoints(host, original)
    # recover() already validates these bounded envelope fields and the seal.
    _, _, length, old, new, saved_offset, saved, _, _, _ = FOOTER.unpack_from(target, len(target)-FOOTER.size)
    spans = [(0, 0, old), (new, old, length-old), (saved_offset, 0, saved)]
    patch = build(original, target, spans)
    if apply(original, patch) != target:
        raise ValueError('Patch failed exact target round trip')
    receipt = dict(schema=1, kind='native-game-bps-build', build='3280710', platform='windows-x86',
                   sourceSha256=ORIGINAL_SHA, targetSha256=target_sha256, patchSha256=digest(patch),
                   sourceCrc32=f'{zlib.crc32(original):08x}', targetCrc32=f'{zlib.crc32(target):08x}',
                   sourceSize=len(original), targetSize=len(target), patchSize=len(patch),
                   endpoints=network, target='Awesomenauts.exe', format='BPS',
                   modifiedGameFiles=['Awesomenauts.exe'], companionProcesses=[],
                   sourceCopySpans=[list(span) for span in spans])
    return patch, receipt


def bounded(path):
    with path.open('rb') as stream:
        data = stream.read(LIMIT+1)
    if len(data) > LIMIT:
        raise ValueError('File exceeds size limit')
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, required=True)
    parser.add_argument('--target', type=Path, required=True)
    parser.add_argument('--target-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    receipt_path = args.output.with_suffix(args.output.suffix + '.json')
    if args.output.exists() or receipt_path.exists():
        parser.error('Output and receipt must be new files; inputs are never modified')
    patch, receipt = create(bounded(args.original), bounded(args.target), args.target_sha256)
    # Exclusive creation prevents replacing an existing patch or an input file.
    with args.output.open('xb') as stream:
        stream.write(patch)
    with receipt_path.open('x', encoding='utf-8') as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps(dict(patchSha256=receipt['patchSha256'], bytes=len(patch), targetSha256=args.target_sha256)))


if __name__ == '__main__':
    main()
