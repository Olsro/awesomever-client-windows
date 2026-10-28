"""Bind the native ladder to the already verified Steam client identity.

No Steam decision is made here. The existing authenticated ladder response gives
this session's platform ID. The server CA and package pin are checked before any
player bearer is transmitted. Only CurrentUser DPAPI ciphertext is published.
"""
import base64
import hashlib
import hmac
import http.client
import json
import re
import ssl
import struct
import time
from datetime import timezone
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID

from client_package import bounded, ladder_endpoint
from client_private import dpapi_protect, publish_private
from client_rotation import certificate_expiry


class PinnedConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, pin, context):
        super().__init__(host, port, context=context, timeout=10)
        self.expected_pin = pin

    def connect(self):
        super().connect()
        try:
            certificate = x509.load_der_x509_certificate(self.sock.getpeercert(binary_form=True))
            spki = certificate.public_key().public_bytes(serialization.Encoding.DER,
                                                        serialization.PublicFormat.SubjectPublicKeyInfo)
            actual = 'sha256//' + base64.b64encode(hashlib.sha256(spki).digest()).decode('ascii')
            if not hmac.compare_digest(actual, self.expected_pin):
                raise ssl.SSLError('Private ladder server pin mismatch')
        except BaseException:
            self.close()
            raise


def ladder_address(endpoint, pin):
    ladder_endpoint(endpoint, pin)
    return urlsplit(endpoint)


def packet_identity(packet):
    # An explicit empty selection returns only the established 56-byte header,
    # even for a populated ladder. No row/name decoder is needed for this read.
    if len(packet) != 56:
        raise RuntimeError('Unexpected ladder identity packet size')
    magic, season, population, count, start, player, rank, points, league, flags, as_of = struct.unpack('<8sIIIIQIIIIQ', packet)
    if (magic != b'AVLDR002' or not 0 < season <= 0x7fffffff or population > 0x7fffffff or
            count or start or not 10**16 <= player < 10**17 or rank > population or
            points > 10**9 or not 1 <= league <= 9 or not rank and (points or league != 9) or
            flags > 15 or (flags & 3) == 3 or (flags & 12) != 4 or not 0 < as_of <= 0x7fffffffffffffff):
        raise RuntimeError('Unexpected ladder identity packet')
    return str(player)


def verified_platform(endpoint, pin, ca, credentials, player_key):
    uri = ladder_address(endpoint, pin)
    if not isinstance(player_key, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', player_key):
        raise ValueError('Invalid private player credential')
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(credentials / 'client.crt'), str(credentials / 'client.key'))
    connection = PinnedConnection(uri.hostname, uri.port, pin, context)
    try:
        connection.request('GET', '/api/v1/game/ladder/native?season=0&from=1&limit=1&steamIds=&version=2',
                           headers={'Authorization': 'Bearer ' + player_key, 'Accept': 'application/octet-stream'})
        response = connection.getresponse()
        headers = response.getheaders()
        lengths = [v for n, v in headers if n.lower() == 'content-length']
        types = [v for n, v in headers if n.lower() == 'content-type']
        if (response.status != 200 or lengths != ['56'] or types != ['application/octet-stream'] or
                any(n.lower() in ('transfer-encoding', 'content-encoding') for n, _ in headers)):
            raise RuntimeError('Private ladder identity read refused')
        return packet_identity(response.read(57))
    finally:
        connection.close()


class LadderPublication:
    def __init__(self, credentials, directory, ca, endpoint, pin):
        ladder_address(endpoint, pin)
        self.credentials, self.directory, self.ca = credentials, directory, ca
        self.endpoint, self.pin = endpoint, pin
        self.fingerprint = self.player_key = self.platform_id = None
        self.public_key = None

    def publish(self):
        """Retryable after promotion: an atomic P12 replaces the derived identity.

        The controller is the only writer. A half-promoted certificate/metadata
        pair is never published. A failed write leaves the previous valid file.
        """
        if (self.credentials / 'rotation.private').exists():
            raise RuntimeError('Finish certificate promotion before ladder publication')
        current = json.loads(bounded(self.credentials / 'session.private', 8192))
        fingerprint, player_key = current.get('fingerprint'), current.get('playerKey')
        if (not isinstance(fingerprint, str) or not re.fullmatch(r'[a-f0-9]{64}', fingerprint) or
                not isinstance(player_key, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', player_key) or
                self.player_key is not None and self.player_key != player_key):
            raise RuntimeError('Private ladder identity changed')
        if type(current.get('expiresAt')) is not int or current['expiresAt'] <= time.time() * 1000:
            raise RuntimeError('Private ladder identity expired')
        if fingerprint == self.fingerprint:
            return False
        key = serialization.load_pem_private_key(bounded(self.credentials / 'client.key', 16384), password=None)
        public_key = key.public_key().public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)
        if self.public_key is not None and self.public_key != public_key:
            raise RuntimeError('Private ladder key changed')
        certificate = x509.load_pem_x509_certificate(bounded(self.credentials / 'client.crt', 16384))
        authority = x509.load_pem_x509_certificate(bounded(self.credentials / 'client-ca.crt', 16384))
        authority.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes,
                                      padding.PKCS1v15(), certificate.signature_hash_algorithm)
        starts = (certificate.not_valid_before_utc if hasattr(certificate, 'not_valid_before_utc')
                  else certificate.not_valid_before.replace(tzinfo=timezone.utc))
        now = int(time.time() * 1000)
        if (certificate.issuer != authority.subject or certificate.public_key().public_numbers() != key.public_key().public_numbers() or
                certificate.fingerprint(hashes.SHA256()).hex() != fingerprint or
                type(current.get('expiresAt')) is not int or current['expiresAt'] != certificate_expiry(certificate) or
                not now < current['expiresAt'] <= certificate_expiry(authority) or starts.timestamp()*1000 > now or
                certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or
                ExtendedKeyUsageOID.CLIENT_AUTH not in certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value):
            raise RuntimeError('Invalid private ladder certificate')
        platform = verified_platform(self.endpoint, self.pin, self.ca, self.credentials, player_key)
        if self.platform_id is not None and platform != self.platform_id:
            raise RuntimeError('Private ladder platform changed')
        payload = pkcs12.serialize_key_and_certificates(b'awesomever-client', key, certificate, [authority],
                                                       serialization.NoEncryption())
        if len(payload) > 16384:
            raise RuntimeError('Private ladder identity exceeds native bounds')
        identity = self.directory / 'client.dpapi'
        configuration = ('endpoint=' + self.endpoint + '\ncaFile=' + str(self.ca.resolve()) + '\npublicKeyPin=' + self.pin +
                         '\nplayerKey=' + player_key + '\nplatformId=' + platform + '\nclientIdentityFile=' + str(identity.resolve()) + '\n')
        # Native configuration currently accepts ASCII absolute Windows paths.
        config = configuration.encode('ascii')
        if len(config) > 8192:
            raise RuntimeError('Private ladder configuration exceeds native bounds')
        publish_private(identity, dpapi_protect(payload))
        if self.fingerprint is None:
            publish_private(self.directory / 'session.dpapi', dpapi_protect(config))
        self.fingerprint, self.player_key, self.platform_id = fingerprint, player_key, platform
        self.public_key = public_key
        return True
