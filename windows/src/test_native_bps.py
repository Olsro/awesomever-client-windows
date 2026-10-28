"""Patch interchange and adversarial bounds, including the shipped C# reader."""
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

from native_bps import LIMIT, apply, build, number

# The server's updater ships its own C# BPS reader; point at it to cross-check.
UPDATER_BPS = os.environ.get('AWESOMEVER_UPDATER_BPS_CS')


def wire(source, target_size, commands, target=b'', metadata=b''):
    patch = (b'BPS1' + number(len(source)) + number(target_size) + number(len(metadata)) +
             metadata + commands + struct.pack('<II', zlib.crc32(source), zlib.crc32(target)))
    return patch + struct.pack('<I', zlib.crc32(patch))


def fixtures():
    source = bytes(range(256)) * 64
    # Independently encoded command stream: positive and negative SourceCopy
    # followed by SourceRead. SourceRead does not move the copy cursor.
    target = source[128:192] + source[32:96] + source[128:192] + source[96:128]
    commands = (number((63 << 2) | 2) + number(256) +
                number((63 << 2) | 2) + number(321) + number(63 << 2) +
                number((31 << 2) | 2) + number(0))
    valid = [('backward-copy', source, wire(source, len(target), commands, target), target)]
    target = b'HEADER' * 100 + source[:6000] + b'replacement' + source[6011:] + b'NATIVE' * 200000
    valid.append(('growth', source, build(source, target, [(600, 0, len(source))]), target))
    valid.append(('shrink', source, build(source, source[512:], [(0, 512, len(source)-512)]), source[512:]))
    valid.append(('unchanged', source, build(source, source, [(0, 0, len(source))]), source))
    valid.append(('literal-only', b'a', build(b'a', b'xyz', []), b'xyz'))
    # Numeric fixture written directly, without this writer's number() function.
    valid.append(('legacy', b'A'*256, wire(b'A'*256, 256, b'\x81B\x78\x86', b'B'+b'A'*255), b'B'+b'A'*255))
    bad = [
        ('source-copy-negative', wire(source, 1, number(2) + number(3))),
        ('source-copy-past-end', wire(source, 1, number(2) + number(len(source) << 1))),
        ('source-copy-length', wire(source, 2, number(6) + number((len(source)-1) << 1))),
        ('target-overflow', wire(source, 1, number(4))),
        ('source-read-past-end', wire(b'', 1, number(0))),
        ('target-copy-refused', wire(source, 1, number(3) + number(0))),
        ('truncated-copy-offset', wire(source, 1, number(2))),
        ('truncated-literal', wire(source, 2, number(5) + b'x')),
        ('oversized-number', wire(source, 1, b'\x00' * 9)),
        ('oversized-target', wire(source, LIMIT+1, b'')),
        ('short-target', wire(source, 2, number(0), source[:1])),
        ('wrong-target-crc', wire(source, 1, number(0), b'?')),
        ('wrong-source-crc', wire(b'?', 1, number(0), b'?')),
        ('wrong-patch-crc', valid[0][2][:-1] + bytes([valid[0][2][-1] ^ 1])),
    ]
    invalid = [(name, b'' if name == 'source-read-past-end' else source, patch) for name, patch in bad]
    patch = valid[0][2]
    invalid += [('truncated-' + str(n), source, patch[:n]) for n in range(len(patch))]
    return valid, invalid


class NativeBpsTests(unittest.TestCase):
    def test_accept_and_reject(self):
        valid, invalid = fixtures()
        for name, source, patch, target in valid:
            with self.subTest(name=name):
                self.assertEqual(apply(source, patch), target)
        for name, source, patch in invalid:
            with self.subTest(name=name), self.assertRaises(ValueError):
                apply(source, patch)

    def test_changed_span_and_sparse_patch_size(self):
        source = random.Random(98).randbytes(1024*1024)
        target = bytearray(b'header'*90 + source + b'new code'*256)
        target[701] ^= 1
        target[400000:400032] = b'x'*32
        patch = build(source, target, [(540, 0, len(source))])
        self.assertEqual(apply(source, patch), target)
        self.assertLess(len(patch), 4096)

    def test_invalid_spans(self):
        for spans in [[(0, -1, 16)], [(0, 0, 33)], [(1, 0, 32)], [(0, 0, 0)],
                      [(0, 0, 16), (15, 0, 16)], [(False, 0, 16)]]:
            with self.subTest(spans=spans), self.assertRaises(ValueError):
                build(b'x'*32, b'x'*32, spans)

    @unittest.skipUnless(UPDATER_BPS and (os.environ.get('AWESOMEVER_TEST_PWSH') or shutil.which('pwsh')), 'Updater Bps.cs or PowerShell runtime unavailable')
    def test_shipped_csharp_reader(self):
        runtime = os.environ.get('AWESOMEVER_TEST_PWSH') or shutil.which('pwsh')
        valid, invalid = fixtures()
        with tempfile.TemporaryDirectory(prefix='awesomever bps ') as temporary:
            root = Path(temporary)
            rows = []
            for i, row in enumerate(valid + invalid):
                name, source, patch = row[:3]
                (root / f'{i}.source').write_bytes(source)
                (root / f'{i}.bps').write_bytes(patch)
                rows.append(dict(id=i, name=name, valid=len(row) == 4,
                                 sha256=hashlib.sha256(row[3]).hexdigest() if len(row) == 4 else None))
            (root / 'cases.json').write_text(json.dumps(rows))
            script = root / 'test.ps1'
            script.write_text('''param([string]$Reader, [string]$Cases)
$ErrorActionPreference = 'Stop'
Add-Type -Path $Reader
$rows = Get-Content -LiteralPath (Join-Path $Cases 'cases.json') -Raw | ConvertFrom-Json
foreach ($row in $rows) {
    $source = [IO.File]::ReadAllBytes((Join-Path $Cases ($row.id.ToString()+'.source')))
    $patch = [IO.File]::ReadAllBytes((Join-Path $Cases ($row.id.ToString()+'.bps')))
    $accepted = $true
    try { $target = [AwesomeverBps]::Apply($source, $patch) } catch { $accepted = $false }
    if ($accepted -ne $row.valid) { throw "Acceptance mismatch: $($row.name)" }
    if ($accepted) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash($target)).Replace('-','').ToLowerInvariant() }
        finally { $sha.Dispose() }
        if ($hash -cne $row.sha256) { throw "Target mismatch: $($row.name)" }
    }
}
Write-Output 'PASS: BPS interchange and malformed input checks'
''')
            result = subprocess.run([runtime, '-NoProfile', '-File', str(script),
                                     UPDATER_BPS, str(root)],
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('PASS: BPS', result.stdout)


if __name__ == '__main__':
    unittest.main()
