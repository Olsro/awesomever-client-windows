#!/usr/bin/env python3
"""Build the pinned 3280710 bot-name fix with the MinGW i686 binutils.

Writes the binary, C guard contract and JVM contract. This only builds local
artifacts; it neither launches the game nor publishes an update.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import pefile

ORIGINAL_SHA = 'dd3648fe99ee2853ea90729c10c1867288e4ceca2314d07d9342d54d98237b9b'
START, END = 0xab9e50, 0xab9f46

def build(original_path, output):
    original = original_path.read_bytes()
    if hashlib.sha256(original).hexdigest() != ORIGINAL_SHA:
        raise ValueError('Expected owned original build 3280710')
    pe = pefile.PE(data=original)
    offset = pe.get_offset_from_rva(START - pe.OPTIONAL_HEADER.ImageBase)
    assert offset == 0x6b9250
    assert not any(e.type and START <= pe.OPTIONAL_HEADER.ImageBase + e.rva < END
                   for block in pe.DIRECTORY_ENTRY_BASERELOC for e in block.entries)
    output.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_name('bot_name_filter.S')
    obj, exe, binary = (output / n for n in ('filter.o', 'filter.exe', 'filter.bin'))
    subprocess.run(['i686-w64-mingw32-as', str(source), '-o', str(obj)], check=True)
    subprocess.run(['i686-w64-mingw32-ld', '--image-base', '0x400000', '--section-start', '.text='+hex(START),
                    '--defsym', 'string_move_range=0x51a560', '--defsym', 'string_destroy=0x450da0',
                    '--defsym', 'filter_cleanup='+hex(END), str(obj), '-o', str(exe)], check=True)
    subprocess.run(['i686-w64-mingw32-objcopy', '-O', 'binary', '-j', '.text', str(exe), str(binary)], check=True)
    patch = binary.read_bytes()[:END-START]
    if len(patch) != END-START:
        raise ValueError('Unexpected patch length')
    binary.write_bytes(patch)
    old = original[offset:offset+len(patch)]
    contract = dict(schema=1, build='3280710', offset=offset, original=old.hex(), replacement=patch.hex())
    (output/'bot-name-filter.json').write_text(json.dumps(contract, indent=2)+'\n')
    header = '/* Exact approved 3280710 bot-name filter; generated from bot_name_filter.json. */\n#define AV_BOT_FILTER_OFFSET '+hex(offset)+'u\n'
    for name, data in [('original', old), ('replacement', patch)]:
        header += 'static const unsigned char av_bot_filter_'+name+'[246]={'+','.join('0x%02x'%v for v in data)+'};\n'
    (output/'bot_name_filter.h').write_text(header)
    print(json.dumps(dict(bytes=len(patch), replacementSha256=hashlib.sha256(patch).hexdigest())))

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    build(args.original, args.output)
