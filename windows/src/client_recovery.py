"""Prepare recovery using fresh Steam proof and the already issued client key.

The expired leaf is never used for TLS admission. HTTPS still verifies the
operator's server authority, and only the independent server verifies Steam.
"""
import base64
import json
import re
import ssl
import time
import urllib.request
from datetime import timezone
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from client_bootstrap import NoRedirect
from client_rotation import certificate_expiry, write_transition


def prepare_recovery(endpoint, ca, ticket_file, output):
    uri = urlsplit(endpoint)
    if (uri.scheme != 'https' or not uri.hostname or uri.username or uri.password or
            uri.query or uri.fragment or uri.path != '/api/v1/steam/recover'):
        raise ValueError('Invalid recovery endpoint')
    ticket = ticket_file.read_bytes()
    if not 32 <= len(ticket) <= 2560:
        raise ValueError('Invalid client ticket bounds')
    current = json.loads((output / 'session.private').read_text())
    if (not re.fullmatch(r'[A-Za-z0-9_-]{43}', current.get('playerKey', '')) or
            not re.fullmatch(r'[a-f0-9]{64}', current.get('fingerprint', ''))):
        raise ValueError('Invalid saved recovery identity')
    key = serialization.load_pem_private_key((output / 'client.key').read_bytes(), password=None)
    old = x509.load_pem_x509_certificate((output / 'client.crt').read_bytes())
    trusted = x509.load_pem_x509_certificate((output / 'client-ca.crt').read_bytes())
    if (old.fingerprint(hashes.SHA256()).hex() != current['fingerprint'] or
            old.public_key().public_numbers() != key.public_key().public_numbers()):
        raise ValueError('Loaded recovery identity mismatch')
    if any((output / name).exists() for name in ('client-next.crt', 'rotation.private')):
        raise RuntimeError('A prepared transition already exists')
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'awesomever-client')])).sign(key, hashes.SHA256())
    body = json.dumps({'ticket': base64.b64encode(ticket).decode('ascii'),
                       'playerKey': current['playerKey'],
                       'csr': csr.public_bytes(serialization.Encoding.PEM).decode('ascii')}).encode('utf-8')
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect())
    with opener.open(urllib.request.Request(endpoint, data=body,
                     headers={'Content-Type': 'application/json'}, method='POST'), timeout=45) as response:
        if response.status != 200:
            raise RuntimeError('Steam recovery refused')
        raw = response.read(32769)
    if len(raw) > 32768:
        raise RuntimeError('Recovery response bounds')
    reply = json.loads(raw)
    if (set(reply) != {'certificatePem', 'authorityPem', 'fingerprint', 'playerKey', 'expiresAt'} or
            reply['playerKey'] != current['playerKey'] or
            not re.fullmatch(r'[a-f0-9]{64}', reply['fingerprint']) or
            reply['fingerprint'] == current['fingerprint'] or type(reply['expiresAt']) is not int):
        raise RuntimeError('Invalid recovery response')
    leaf = x509.load_pem_x509_certificate(reply['certificatePem'].encode('ascii'))
    authority = x509.load_pem_x509_certificate(reply['authorityPem'].encode('ascii'))
    if authority.fingerprint(hashes.SHA256()) != trusted.fingerprint(hashes.SHA256()):
        raise RuntimeError('Recovery changed the client authority')
    authority.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes,
                                  padding.PKCS1v15(), leaf.signature_hash_algorithm)
    now = int(time.time() * 1000)
    starts = (leaf.not_valid_before_utc if hasattr(leaf, 'not_valid_before_utc')
              else leaf.not_valid_before.replace(tzinfo=timezone.utc))
    if (leaf.issuer != authority.subject or
            leaf.public_key().public_numbers() != key.public_key().public_numbers() or
            leaf.fingerprint(hashes.SHA256()).hex() != reply['fingerprint'] or
            certificate_expiry(leaf) != reply['expiresAt'] or starts.timestamp() * 1000 > now or
            not now < reply['expiresAt'] <= certificate_expiry(authority) or
            leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or
            ExtendedKeyUsageOID.CLIENT_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value):
        raise RuntimeError('Invalid recovered certificate')
    # Reuse the atomic promotion journal. No overlap or offline lease is created.
    journal = {'fingerprint': reply['fingerprint'], 'expiresAt': reply['expiresAt'],
               'previousFingerprint': current['fingerprint'],
               'previousAcceptedUntil': min(certificate_expiry(old), now)}
    write_transition(output, reply['certificatePem'].encode('ascii'), journal)
    return {'recoveryPrepared': True, 'clientPrivateKeyUnchanged': True,
            'playerCredentialUnchanged': True}


class RecoverySchedule:
    RETRY = 60

    def __init__(self, clock=time.time):
        self.clock = clock
        self.required = False
        self.next_attempt = 0

    def request(self):
        self.required = True

    def due(self, renewal):
        expired = (renewal.identity_expired() or
                   renewal.lease_expiry is not None and self.clock() >= renewal.lease_expiry)
        return (self.required or expired) and self.clock() >= self.next_attempt

    def failed(self):
        self.required = True
        self.next_attempt = self.clock() + self.RETRY

    def recovered(self):
        self.required = False
        # The following lease renewal may fail too. Do not loop fresh tickets
        # merely because the preserved previous lease is already expired.
        self.next_attempt = self.clock() + self.RETRY
