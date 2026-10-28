"""Observe server-side invalidation without renewing or granting any access."""
import json
import re
import ssl
import time
import urllib.request
from urllib.error import HTTPError
from urllib.parse import urlsplit

from client_bootstrap import NoRedirect


def check_session(endpoint, ca, credentials):
    uri = urlsplit(endpoint)
    if (uri.scheme != 'https' or not uri.hostname or uri.username or uri.password or
            uri.query or uri.fragment or uri.path != '/api/v1/steam/session/status'):
        raise ValueError('Invalid session status endpoint')
    saved = json.loads((credentials / 'session.private').read_text())
    key, fingerprint = saved.get('playerKey', ''), saved.get('fingerprint', '')
    if (not isinstance(key, str) or not isinstance(fingerprint, str) or
            not re.fullmatch(r'[A-Za-z0-9_-]{43}', key) or
            not re.fullmatch(r'[a-f0-9]{64}', fingerprint)):
        raise ValueError('Invalid saved session')
    body = json.dumps({'playerKey': key, 'fingerprint': fingerprint}).encode('ascii')
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect())
    with opener.open(urllib.request.Request(endpoint, data=body,
                     headers={'Content-Type': 'application/json'}, method='POST'), timeout=3) as response:
        if response.status != 200 or response.headers.get_content_type() != 'application/json':
            raise RuntimeError('Session status unavailable')
        raw = response.read(65)
    if len(raw) > 64:
        raise RuntimeError('Session status response bounds')
    reply = json.loads(raw)
    if type(reply) is not dict or set(reply) != {'active'} or reply['active'] is not True:
        raise RuntimeError('Invalid session status response')
    # Deliberately no credential write and no lease/certificate deadline update.


class SessionMonitor:
    INTERVAL = 15
    BACKOFF = 60

    def __init__(self, endpoint, ca, credentials, clock=time.monotonic):
        self.endpoint, self.ca, self.credentials = endpoint, ca, credentials
        self.clock = clock
        self.next_check = clock() + self.INTERVAL

    def tick(self, recovery):
        now = self.clock()
        if now < self.next_check or recovery.required:
            return
        self.next_check = now + self.INTERVAL
        try:
            check_session(self.endpoint, self.ca, self.credentials)
        except HTTPError as error:
            if error.code in (401, 403):
                recovery.request()
            elif error.code in (404, 405, 429) or 300 <= error.code < 400:
                # Throttling and an older server lacking this optional endpoint
                # back off. A temporary 5xx keeps the short observation cadence,
                # without submitting any Steam ticket while it remains down.
                self.next_check = now + self.BACKOFF
        except (OSError, TimeoutError, RuntimeError, ValueError):
            # A transport failure is not an explicit authorization refusal.
            # Retain the last confirmed deadlines; try again after INTERVAL.
            pass
