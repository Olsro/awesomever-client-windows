#!/usr/bin/env python3
"""Generate public, embedded server trust configuration for a native build.

Only public HTTPS origins, certificate authorities and SPKI pins belong here.
Never supply a signing key, player credential or Steam ticket.
"""
import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--origin', required=True)
    parser.add_argument('--game-origin', required=True, help='HTTPS origin serving the authenticated game/Ladder API')
    parser.add_argument('--authority', type=Path, required=True)
    parser.add_argument('--pin', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    for origin in (args.origin,args.game_origin):
        try:
            url = urlsplit(origin)
            if (url.scheme != 'https' or not url.hostname or url.username or url.password
                    or url.path not in ('', '/') or url.query or url.fragment
                    or len(origin) > 1000 or not origin.isascii()
                    or re.search(r'[\s\\]', origin)):
                parser.error('Expected an HTTPS origin without credentials or a path.')
            if url.port is not None and not 1 <= url.port <= 65535:
                parser.error('Invalid HTTPS port.')
        except ValueError:
            parser.error('Invalid HTTPS origin or port.')
    if not re.fullmatch(r'sha256//[A-Za-z0-9+/]{43}=', args.pin):
        parser.error('Expected one SHA-256 SPKI pin.')
    authority = args.authority.read_text(encoding='ascii')
    if len(authority) >= 16384 or not re.fullmatch(
            r'(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+', authority):
        parser.error('Expected a bounded public certificate PEM bundle.')
    text = '/* Generated public configuration. Contains no private credentials. */\n'
    text += '#define AV_GAME_LADDER_ORIGIN ' + json.dumps(args.game_origin.rstrip('/')) + '\n'
    for name, value in [('ORIGIN', args.origin.rstrip('/')), ('AUTHORITY', authority), ('PIN', args.pin)]:
        symbol = 'AV_GAME_BOOTSTRAP_ORIGIN' if name == 'ORIGIN' else 'AV_GAME_SERVER_' + name
        text += '#define ' + symbol + ' ' + json.dumps(value, ensure_ascii=True) + '\n'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding='ascii')


if __name__ == '__main__':
    main()
