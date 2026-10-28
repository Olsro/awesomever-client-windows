"""Recoverable public-certificate promotion; the private key never changes.

The prepared transition is a journal. Replace the certificate first (one atomic
rename), then session metadata. A retry can finish either side of that boundary.
Only the controller writes these files; the native callback reads client.crt.
"""
import json
import os
import re
import time
from datetime import timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtendedKeyUsageOID


def certificate_expiry(certificate):
    stamp = (certificate.not_valid_after_utc if hasattr(certificate, 'not_valid_after_utc')
             else certificate.not_valid_after.replace(tzinfo=timezone.utc))
    return int(stamp.timestamp() * 1000)


def write_transition(output, certificate, journal):
    """Publish the complete journal last; partial public staging is disposable."""
    created = []
    try:
        for name, data in [('client-next.crt', certificate),
                           ('rotation.private.stage', json.dumps(journal).encode('utf-8'))]:
            path = output / name
            with path.open('xb') as stream:
                created.append(path)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            path.chmod(0o600)
        (output / 'rotation.private.stage').replace(output / 'rotation.private')
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise


def promote_rotation(output, reconcile_expired=False):
    journal = output / 'rotation.private'
    transition = json.loads(journal.read_text())
    current = json.loads((output / 'session.private').read_text())
    if (set(transition) != {'fingerprint', 'expiresAt', 'previousFingerprint', 'previousAcceptedUntil'} or
            any(not isinstance(transition[name], str) or not re.fullmatch(r'[a-f0-9]{64}', transition[name])
                for name in ('fingerprint', 'previousFingerprint')) or
            transition['fingerprint'] == transition['previousFingerprint'] or
            type(transition['expiresAt']) is not int or type(transition['previousAcceptedUntil']) is not int or
            current.get('fingerprint') not in (transition['previousFingerprint'], transition['fingerprint']) or
            not re.fullmatch(r'[A-Za-z0-9_-]{43}', current.get('playerKey', ''))):
        raise RuntimeError('Invalid prepared certificate transition')
    key = serialization.load_pem_private_key((output / 'client.key').read_bytes(), password=None)
    authority = x509.load_pem_x509_certificate((output / 'client-ca.crt').read_bytes())
    loaded = x509.load_pem_x509_certificate((output / 'client.crt').read_bytes())
    loaded_fingerprint = loaded.fingerprint(hashes.SHA256()).hex()
    stage = output / 'client-next.crt'
    already_promoted = loaded_fingerprint == transition['fingerprint']
    if not already_promoted and loaded_fingerprint != transition['previousFingerprint']:
        raise RuntimeError('Loaded certificate changed during promotion')
    if current['fingerprint'] == transition['fingerprint'] and not already_promoted:
        raise RuntimeError('Session metadata preceded certificate promotion')
    certificate = loaded if already_promoted else x509.load_pem_x509_certificate(stage.read_bytes())
    authority.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes,
                                  padding.PKCS1v15(), certificate.signature_hash_algorithm)
    now = int(time.time() * 1000)
    starts = (certificate.not_valid_before_utc if hasattr(certificate, 'not_valid_before_utc')
              else certificate.not_valid_before.replace(tzinfo=timezone.utc))
    if (certificate.fingerprint(hashes.SHA256()).hex() != transition['fingerprint'] or
            certificate.issuer != authority.subject or
            certificate.public_key().public_numbers() != key.public_key().public_numbers() or
            loaded.public_key().public_numbers() != key.public_key().public_numbers() or
            certificate_expiry(certificate) != transition['expiresAt'] or
            starts.timestamp() * 1000 > now or
            (not reconcile_expired and now >= transition['expiresAt']) or
            transition['expiresAt'] > certificate_expiry(authority) or
            certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or
            ExtendedKeyUsageOID.CLIENT_AUTH not in certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value):
        raise RuntimeError('Invalid replacement certificate')
    # Preserve the player credential and the last confirmed lease verbatim.
    updated = dict(current, fingerprint=transition['fingerprint'], expiresAt=transition['expiresAt'])
    metadata_stage = output / 'session-promoted.private'
    # This stage is disposable; the journal remains until both renames succeed.
    with metadata_stage.open('wb') as stream:
        stream.write(json.dumps(updated).encode('utf-8'))
        stream.flush()
        os.fsync(stream.fileno())
    metadata_stage.chmod(0o600)
    if not already_promoted:
        stage.replace(output / 'client.crt')
    metadata_stage.replace(output / 'session.private')
    stage.unlink(missing_ok=True)
    journal.unlink()
    return {'certificatePromoted': True, 'expiresAt': updated['expiresAt'],
            'clientPrivateKeyUnchanged': True, 'playerCredentialUnchanged': True}


class RotationSchedule:
    # The shortest server rotation window is 150 seconds (a ten-minute leaf).
    # Start at 120 seconds, leaving time for a failed request and a retry.
    LEAD = 120
    RETRY = 30

    def __init__(self, expiry, clock=time.time):
        self.clock = clock
        self.confirmed(expiry)

    def confirmed(self, expiry):
        self.next_attempt = expiry / 1000 - self.LEAD

    def due(self):
        return self.clock() >= self.next_attempt

    def failed(self):
        self.next_attempt = self.clock() + self.RETRY
