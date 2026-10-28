"""Distribution preflight refusals, independent of Steam or an owned game."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import client_package as package
from client_session import launch_command, main


class PackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Package test CA')])
        now = datetime.now(timezone.utc)
        cls.pem = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(1).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.game = self.root / 'game'; self.game.mkdir()
        self.folder = self.root / 'package'; self.folder.mkdir()
        (self.folder / 'certificates').mkdir()
        self.ca = self.folder / 'certificates/server-ca.pem'
        self.ca.write_bytes(self.pem)
        (self.game / 'steam_appid.txt').write_text('204300\n')
        self.manifest = self.folder / 'manifest.json'
        # Small synthetic layout uses the same URL capacities. Real whole-image
        # acceptance is checked separately against the pinned owned executable.
        self.slots = tuple((64 + i * 128, value) for i, (_, value) in enumerate(package.SLOTS))
        original = bytearray(b'X' * 512)
        installed = original.copy()
        endpoints = dict(userdata='https://game.example:443/api/', rooms='https://game.example:444/api/')
        changes = []
        for name, (offset, value) in zip(('userdata', 'rooms'), self.slots):
            original[offset:offset + len(value)] = value
            installed[offset:offset + len(value)] = package.endpoint_bytes(endpoints[name], len(value))
            changes.append(dict(offset=offset, length=len(value), url=endpoints[name]))
        self.original_hash = package.digest(original)
        self.image = self.game / 'Awesomenauts.exe'; self.image.write_bytes(installed)
        for name in ('INSTALL.txt', 'Start-Awesomever.ps1', 'Awesomenauts.exe.bps'):
            (self.folder / name).write_bytes(b'fixture')
        self.data = dict(schemaVersion=1, profile='windows-3280710-endpoints-only', platform='windows-x86', build='3280710',
            files={name:dict(size=(self.folder / name).stat().st_size, sha256=package.digest((self.folder / name).read_bytes())) for name in package.FILES},
            trust=dict(path='certificates/server-ca.pem', sha256=package.digest(self.pem)), endpoints=endpoints,
            patches=[dict(format='BPS', path='Awesomenauts.exe.bps', target='Awesomenauts.exe', sourceSha256=self.original_hash,
                targetSha256=package.digest(installed), sourceSize=512, targetSize=512, replacements=changes)])
        for target, value in (('SLOTS', self.slots), ('ORIGINAL_SHA', self.original_hash)):
            active = patch.object(package, target, value); active.start(); self.addCleanup(active.stop)
        self.save()

    def save(self): self.manifest.write_text(json.dumps(self.data))
    def validate(self): return package.validate_package(self.manifest, self.game, self.ca)
    def reject(self):
        self.save()
        with self.assertRaises((ValueError, OSError)): self.validate()
    def rehash_image(self):
        self.data['patches'][0]['targetSha256'] = package.digest(self.image.read_bytes())

    def authenticated(self):
        self.data.update(schemaVersion=2, profile=package.AUTH_PROFILE,
            authentication=dict(bootstrapEndpoint='https://auth.example:8444/api/v1/steam/bootstrap',
                                controller=package.CONTROLLER, collector=package.COLLECTOR, starter=package.STARTER))
        for name in package.RUNTIME_REQUIRED:
            path = self.folder / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b'runtime fixture')
            self.data['files'][name] = dict(size=path.stat().st_size, sha256=package.digest(path.read_bytes()))
        self.save()

    def with_ladder(self):
        self.authenticated()
        self.data.update(schemaVersion=3, profile=package.LADDER_PROFILE)
        self.data['authentication']['ladder'] = dict(endpoint=self.data['endpoints']['userdata'][:-5],
            publicKeyPin='sha256//' + 'A'*43 + '=', starter=package.LADDER_STARTER, adapter=package.LADDER_DLL)
        for name in package.LADDER_REQUIRED:
            path = self.folder / name; path.write_bytes(b'ladder fixture')
            self.data['files'][name] = dict(size=path.stat().st_size, sha256=package.digest(path.read_bytes()))
        self.save()

    def with_network(self):
        self.with_ladder()
        self.data.update(schemaVersion=4, profile=package.NETWORK_PROFILE)
        slots = tuple((320 + i * 64, value) for i, (_, value) in enumerate(package.NAT_SLOTS))
        active = patch.object(package, 'NAT_SLOTS', slots); active.start(); self.addCleanup(active.stop)
        original = bytearray(self.image.read_bytes())
        for offset, value in self.slots: original[offset:offset + len(value)] = value
        installed = bytearray(self.image.read_bytes())
        self.data['endpoints']['natPunch'] = '192.0.2.10'
        for offset, value in slots:
            original[offset:offset + len(value)] = value
            installed[offset:offset + len(value)] = package.hostname_bytes('192.0.2.10', len(value))
            self.data['patches'][0]['replacements'].append(dict(offset=offset, length=len(value), hostname='192.0.2.10'))
        active = patch.object(package, 'ORIGINAL_SHA', package.digest(original)); active.start(); self.addCleanup(active.stop)
        self.data['patches'][0]['sourceSha256'] = package.digest(original)
        self.image.write_bytes(installed); self.rehash_image(); self.save()
        return slots

    def test_network_profile_retains_ladder_and_declares_both_nat_slots(self):
        self.with_network()
        self.assertIsNotNone(self.validate().authentication.ladder)
        self.data.update(schemaVersion=3, profile=package.LADDER_PROFILE); self.reject()

    def test_network_guard_refuses_partial_pair_padding_and_code_changes(self):
        slots = self.with_network(); accepted = self.image.read_bytes()
        for offset, value in slots:
            for changed in (value, b'nat.example'.ljust(len(value), b'\0'),
                            package.hostname_bytes('192.0.2.10', len(value))[:-1]+b'X'):
                image = bytearray(accepted); image[offset:offset+len(value)] = changed
                self.image.write_bytes(image); self.rehash_image(); self.reject()
        image = bytearray(accepted); image[0] ^= 1
        self.image.write_bytes(image); self.rehash_image(); self.reject()

    def test_network_host_and_patch_metadata_cannot_be_redefined(self):
        self.with_network()
        self.data['patches'][0]['replacements'][-1]['offset'] += 1; self.reject()
        for host in ('0.0.0.0', '224.0.0.1', '01.2.3.4', '1.2.3.999', 'x'*34, 'UPPER', 'x:61111', 'x/y', ''):
            with self.subTest(host=host), self.assertRaises(ValueError): package.hostname_bytes(host, 34)

    def test_ladder_contract_binds_components_and_game_server(self):
        self.with_ladder()
        ladder = self.validate().authentication.ladder
        self.assertEqual(ladder.endpoint, 'https://game.example:443')
        self.assertEqual(ladder.starter, self.folder.resolve() / package.LADDER_STARTER)
        self.assertEqual(ladder.adapter_sha256, self.data['files'][package.LADDER_DLL]['sha256'])
        self.data['authentication']['ladder']['endpoint'] = 'https://other.example:443'
        self.reject()

    def test_ladder_cannot_be_downgraded_to_legacy_profile(self):
        self.with_ladder(); self.data.update(schemaVersion=2, profile=package.AUTH_PROFILE)
        self.reject()
        del self.data['authentication']['ladder']; self.reject()

    def test_ladder_requires_both_binaries_and_both_license_notices(self):
        self.with_ladder()
        for name in package.LADDER_REQUIRED:
            record = self.data['files'].pop(name)
            with self.subTest(name=name): self.reject()
            self.data['files'][name] = record

    def test_ladder_pin_and_component_paths_are_strict(self):
        self.with_ladder()
        ladder = self.data['authentication']['ladder']
        for field, value in [('publicKeyPin', 'sha256//'+'A'*42+'B='), ('publicKeyPin', 'not-a-pin'),
                             ('starter', package.STARTER), ('adapter', package.NATIVE_DLL)]:
            previous = ladder[field]; ladder[field] = value
            with self.subTest(field=field, value=value): self.reject()
            ladder[field] = previous

    def test_authenticated_package_derives_all_launch_arguments(self):
        self.authenticated(); identity = self.validate()
        args = SimpleNamespace(collector=None, collector_sha256=None, endpoint=None, starter=None)
        package.bind_package_launch(args, identity)
        self.assertEqual(args.collector, self.folder.resolve() / package.COLLECTOR)
        self.assertEqual(args.starter, self.folder.resolve() / package.STARTER)
        self.assertEqual(args.collector_sha256, self.data['files'][package.COLLECTOR]['sha256'])
        self.assertEqual(args.endpoint, self.data['authentication']['bootstrapEndpoint'])

    def test_authenticated_package_refuses_split_authority_or_native_component(self):
        self.authenticated(); identity = self.validate()
        for key, value in [('endpoint', 'https://other.example:443/api/v1/steam/bootstrap'),
                           ('collector_sha256', '0' * 64), ('collector', self.image), ('starter', self.image)]:
            args = SimpleNamespace(collector=None, collector_sha256=None, endpoint=None, starter=None)
            setattr(args, key, value)
            with self.subTest(key=key), self.assertRaises(ValueError): package.bind_package_launch(args, identity)

    def test_authenticated_runtime_tampering_and_missing_companion(self):
        self.authenticated(); (self.folder / package.NATIVE_DLL).write_bytes(b'changed'); self.reject()
        (self.folder / package.NATIVE_DLL).unlink(); self.reject()

    def test_authenticated_unlisted_runtime_dll_is_rejected(self):
        self.authenticated()
        (self.folder / 'runtime/native/unexpected.dll').write_bytes(b'shadow library')
        self.reject()

    def test_authenticated_runtime_cannot_escape_or_alias_windows_paths(self):
        self.authenticated()
        for name in ['runtime/../outside.exe', 'runtime/native/AUX.dll', 'runtime/native/extra.exe',
                     'runtime/awesomever-session/_internal/x.', 'runtime/awesomever-session/_internal/x:y',
                     'runtime/awesomever-session/_internal/../x']:
            with self.subTest(name=name): self.assertFalse(package.runtime_path(name))
        self.data['files'][package.COLLECTOR.upper()] = self.data['files'][package.COLLECTOR]
        self.reject()

    def test_authenticated_empty_metadata_is_valid_but_empty_components_are_not(self):
        self.authenticated()
        name = 'runtime/awesomever-session/_internal/example.dist-info/REQUESTED'
        path = self.folder / name; path.parent.mkdir(parents=True); path.write_bytes(b'')
        self.data['files'][name] = dict(size=0, sha256=package.digest(b'')); self.save()
        self.validate()
        (self.folder / package.COLLECTOR).write_bytes(b'')
        self.data['files'][package.COLLECTOR] = dict(size=0, sha256=package.digest(b'')); self.reject()

    def test_authenticated_bootstrap_endpoint_policy(self):
        self.authenticated()
        for endpoint in ['http://a:443/api/v1/steam/bootstrap', 'https://user@a:443/api/v1/steam/bootstrap',
                         'https://a:0/api/v1/steam/bootstrap', 'https://a:443/api/v1/steam/bootstrap?secret=1',
                         'https://a:443/other', 'https://a:443/api/v1/steam/bootstrap#x']:
            with self.subTest(endpoint=endpoint):
                self.data['authentication']['bootstrapEndpoint'] = endpoint; self.reject()

    def test_authenticated_profile_cannot_be_downgraded(self):
        self.authenticated(); self.data['schemaVersion'] = 1; self.reject()
        self.data['profile'] = 'windows-3280710-endpoints-only'; self.reject()

    def test_authenticated_preflight_binds_without_collecting(self):
        self.authenticated()
        arguments = ['client_session.py', '--preflight-only', '--ca', str(self.ca),
                     '--game', str(self.game), '--manifest', str(self.manifest)]
        with patch('sys.argv', arguments), patch('client_session.os', SimpleNamespace(name='nt')), \
                patch('client_session.TicketAgent') as agent, patch('builtins.print'):
            main(); agent.assert_not_called()

    def test_valid_package_passes_hash_to_native_starter(self):
        identity = self.validate()
        self.assertEqual(identity.ca, self.ca.resolve())
        command = launch_command(self.root / 'starter.exe', self.game, self.root / 'credentials', self.ca, identity)
        self.assertEqual(command[-1], self.data['patches'][0]['targetSha256'])
        self.assertEqual(len(command), 5)
        self.assertEqual(command[1], str(self.game.resolve()))

    def test_legacy_call_does_not_gain_a_caller_selected_image(self):
        self.assertEqual(len(launch_command(Path('starter'), self.game, Path('private'), self.ca)), 4)

    def test_manifest_cannot_authorize_code_changes(self):
        image = bytearray(self.image.read_bytes()); image[1] ^= 1; self.image.write_bytes(image)
        self.rehash_image(); self.reject()

    def test_manifest_cannot_select_another_original(self):
        self.data['patches'][0]['sourceSha256'] = '0' * 64; self.reject()

    def test_undeclared_target_change(self):
        self.image.write_bytes(self.image.read_bytes() + b'x'); self.reject()

    def test_target_hash_mismatch(self):
        self.data['patches'][0]['targetSha256'] = '0' * 64; self.reject()

    def test_second_slot_padding_is_verified_even_with_matching_hash(self):
        image = bytearray(self.image.read_bytes()); offset, value = self.slots[1]
        image[offset + len(value) - 1] = 1; self.image.write_bytes(image)
        self.rehash_image(); self.reject()

    def test_manifest_endpoints_must_match_installed_game(self):
        self.data['endpoints']['rooms'] = 'https://other.example:444/api/'; self.reject()

    def test_replacement_offsets_cannot_be_redefined(self):
        self.data['patches'][0]['replacements'][0]['offset'] += 1; self.reject()

    def test_profile_and_schema_are_not_coerced(self):
        for key, value in [('schemaVersion', True), ('schemaVersion', 2), ('platform', 'linux'), ('build', 3280710), ('profile', 'arbitrary')]:
            before = self.data[key]; self.data[key] = value
            with self.subTest(key=key): self.reject()
            self.data[key] = before

    def test_duplicate_keys_are_rejected(self):
        self.manifest.write_text(self.manifest.read_text().replace('"schemaVersion": 1', '"schemaVersion": 1, "schemaVersion": 1'))
        with self.assertRaises(ValueError): self.validate()

    def test_manifest_bounds(self):
        self.manifest.write_bytes(b' ' * (128 * 1024 + 1))
        with self.assertRaises(ValueError): self.validate()

    def test_modified_package_file(self):
        (self.folder / 'Start-Awesomever.ps1').write_bytes(b'changed'); self.reject()

    def test_ca_hash_disagreement(self):
        self.data['trust']['sha256'] = '0' * 64; self.reject()

    def test_different_configured_ca_is_rejected(self):
        other = self.root / 'other.pem'; other.write_bytes(self.pem)
        with self.assertRaises(ValueError): package.validate_package(self.manifest, self.game, other)

    def test_private_key_material_cannot_hide_in_trust(self):
        self.ca.write_bytes(self.pem + b'-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n')
        self.data['trust']['sha256'] = package.digest(self.ca.read_bytes())
        self.data['files']['certificates/server-ca.pem'] = dict(size=self.ca.stat().st_size, sha256=self.data['trust']['sha256'])
        self.reject()

    def test_ca_symlink_cannot_escape_package(self):
        other = self.root / 'outside.pem'; other.write_bytes(self.pem)
        self.ca.unlink(); self.ca.symlink_to(other); self.reject()

    def test_manifest_paths_cannot_escape_package(self):
        self.data['trust']['path'] = '../outside.pem'; self.reject()

    def test_unexpected_files(self):
        self.data['files']['../outside.exe'] = dict(size=1, sha256='0' * 64); self.reject()

    def test_wrong_app_id(self):
        (self.game / 'steam_appid.txt').write_text('1234'); self.reject()

    def test_endpoint_policy(self):
        for value in ['http://a:443/api/', 'https://a:0/api/', 'https://a:65536/api/',
                      'https://a..b:443/api/', 'https://-a:443/api/', 'https://A:443/api/',
                      'https://a:443/api/?q', 'https://u@a:443/api/', 'https://01.2.3.4:443/api/',
                      'https://224.0.0.1:443/api/', 'https://0.0.0.0:443/api/', 'https://999.2.3.4:443/api/']:
            with self.subTest(value=value), self.assertRaises(ValueError): package.endpoint_bytes(value, 60)
        self.assertTrue(package.endpoint_bytes('https://a:1/api/', 60).startswith(b'https://a:1/api/\0'))

    def test_preflight_only_accepts_valid_package_without_starting_or_collecting(self):
        arguments = ['client_session.py', '--preflight-only', '--ca', str(self.ca),
                     '--game', str(self.game), '--manifest', str(self.manifest)]
        with patch('sys.argv', arguments), patch('client_session.os', SimpleNamespace(name='nt')), \
                patch('client_session.TicketAgent') as agent, patch('client_session.subprocess.run') as run, \
                patch('builtins.print') as output:
            main()
            agent.assert_not_called(); run.assert_not_called()
            receipt = json.loads(output.call_args.args[0])
            self.assertTrue(receipt['packageVerified']); self.assertFalse(receipt['gameLaunched'])
            self.assertFalse(receipt['steamCredentialsAccessed'])

    def test_bad_manifest_fails_before_steam_collector(self):
        self.data['patches'][0]['sourceSha256'] = '0' * 64; self.save()
        arguments = ['client_session.py', '--collector', 'collector.exe', '--collector-sha256', 'a' * 64,
                     '--endpoint', 'https://game.example:8444/api/v1/steam/bootstrap', '--ca', str(self.ca),
                     '--starter', 'starter.exe', '--game', str(self.game), '--manifest', str(self.manifest)]
        with patch('sys.argv', arguments), patch('client_session.os', SimpleNamespace(name='nt')), patch('client_session.TicketAgent') as agent:
            with self.assertRaises(ValueError): main()
            agent.assert_not_called()


if __name__ == '__main__': unittest.main()
