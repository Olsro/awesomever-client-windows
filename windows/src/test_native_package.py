"""Owned-build packaging acceptance; never executes or publishes the game.

AV_NATIVE_PACKAGE_INPUTS points to a private JSON file containing original,
target, targetSha256, configuration and licenses paths. Game assets stay local.
"""
import io
import json
import os
from pathlib import Path
import re
import unittest
import zipfile

from assemble_native_package import LICENSES, PROFILE, MEMORY_PROFILE, assemble, configuration
from build_native_patch import create, digest
from embed_pe import FOOTER
from native_bps import apply


@unittest.skipUnless(os.environ.get('AV_NATIVE_PACKAGE_INPUTS'), 'Owned native game build not supplied')
class NativePackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        inputs = json.loads(Path(os.environ['AV_NATIVE_PACKAGE_INPUTS']).read_text())
        cls.original = Path(inputs['original']).read_bytes()
        cls.target = Path(inputs['target']).read_bytes()
        cls.target_sha = inputs['targetSha256']
        cls.header = Path(inputs['configuration']).read_bytes()
        cls.licenses = {name: (Path(inputs['licenses']) / name).read_bytes() for name in LICENSES}

    def test_deterministic_single_patch_roundtrip(self):
        package, manifest = assemble(self.original, self.target, self.target_sha, self.header, self.licenses)
        self.assertEqual(assemble(self.original, self.target, self.target_sha, self.header, self.licenses)[0], package)
        with zipfile.ZipFile(io.BytesIO(package)) as archive:
            self.assertEqual(set(archive.namelist()), {'manifest.json', 'SHA256SUMS', 'Awesomenauts.exe.bps', 'INSTALL.txt'} |
                             {'licenses/' + name for name in LICENSES})
            self.assertEqual(apply(self.original, archive.read('Awesomenauts.exe.bps')), self.target)
            self.assertEqual(manifest['profile'], PROFILE)
            self.assertEqual(manifest['schemaVersion'], 5)
            self.assertEqual(set(manifest['endpoints']), {'userdata', 'rooms', 'natPunch'})
            self.assertEqual(manifest['launch']['path'], 'Awesomenauts.exe')
            self.assertTrue(manifest['trust']['embedded'])
            for name, record in manifest['files'].items():
                self.assertEqual(record, dict(size=len(archive.read(name)), sha256=digest(archive.read(name))))
            self.assertEqual(archive.read('SHA256SUMS').decode('ascii'), ''.join(
                digest(archive.read(name)) + '  ' + name + '\n' for name in sorted(archive.namelist()) if name != 'SHA256SUMS'))
            self.assertLess(len(archive.read('Awesomenauts.exe.bps')), len(self.target)-len(self.original)+8192)

    def test_pins_and_original_code_protection(self):
        with self.assertRaises(ValueError):
            create(bytes([self.original[0] ^ 1]) + self.original[1:], self.target, self.target_sha)
        with self.assertRaises(ValueError):
            create(self.original, self.target[:-1], self.target_sha)
        # Even a resealed target with a supplied new hash may not change original
        # code outside the explicitly accepted endpoint slots.
        bad = bytearray(self.target)
        fields = FOOTER.unpack_from(bad, len(bad)-FOOTER.size)
        bad[fields[4]+1000] ^= 1
        fields = (*fields[:-1], bytes.fromhex(digest(bad[:-FOOTER.size])))
        FOOTER.pack_into(bad, len(bad)-FOOTER.size, *fields)
        with self.assertRaises(ValueError):
            create(self.original, bad, digest(bad))

    def test_memory_package_uses_the_same_pinned_image_without_executable_files(self):
        package, manifest = assemble(self.original, self.target, self.target_sha, self.header, self.licenses, memory_launch=True)
        self.assertEqual(manifest['schemaVersion'], 6)
        self.assertEqual(manifest['profile'], MEMORY_PROFILE)
        self.assertEqual(manifest['launch'], dict(path='Awesomenauts.exe', workingDirectory='game', mode='memory-v1'))
        with zipfile.ZipFile(io.BytesIO(package)) as archive:
            self.assertFalse(any(name.lower().endswith(('.exe', '.dll', '.ps1')) for name in archive.namelist()))
            self.assertEqual(apply(self.original, archive.read('Awesomenauts.exe.bps')), self.target)
            self.assertIn(b'only in memory', archive.read('INSTALL.txt'))

    def test_configuration_mismatch_refused(self):
        _, receipt = create(self.original, self.target, self.target_sha)
        for header in [self.header + b'#define AV_GAME_SERVER_PIN "duplicate"\n',
                       self.header.replace(b'AV_GAME_LADDER_ORIGIN', b'AV_GAME_UNKNOWN_ORIGIN'),
                       re.sub(rb'(#define AV_GAME_LADDER_ORIGIN )"[^\n]*"',
                              rb'\1"https://mismatch.invalid:443"', self.header),
                       self.header.replace(b'BEGIN CERTIFICATE', b'BEGIN PRIVATE KEY')]:
            with self.subTest(header_size=len(header)), self.assertRaises(ValueError):
                configuration(header, self.target, receipt['endpoints'])
        with self.assertRaises(ValueError):
            configuration(self.header, b'not the native image', receipt['endpoints'])

    def test_missing_notices_refused(self):
        with self.assertRaises(ValueError):
            assemble(self.original, self.target, self.target_sha, self.header,
                     {name: data for name, data in self.licenses.items() if name != 'OpenSSL-LICENSE.txt'})


if __name__ == '__main__':
    unittest.main()
