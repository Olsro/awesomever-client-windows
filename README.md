# AwesomEver client patch (Windows)

Client-side patch that lets the original **Awesomenauts** (build 3280710,
game version 4.7.2) connect to an AwesomEver community server. Each player
keeps their own copy of the game: no game file is included or distributed.

The patch is injected into the player's own `Awesomenauts.exe` (Windows,
also Linux through Proton) and distributed as a BPS patch. It implements the
Steam-ticket bootstrap of a client certificate, lease renewal, mutual TLS to
the game server, the private Ladder, and the same reliability fixes. It
announces its client revision (`X-Awesomever-Client-Revision`), so a server
can recognise outdated patches.

## Building for your own server

Everything server-specific is supplied at build time and is public:
HTTPS origins, the server's certificate authority and the SPKI pin of its
bootstrap key. Nothing in this repository identifies a particular server, and
no private key or player credential is ever needed or embedded.

See [`windows/README.md`](windows/README.md) for the Docker build, which runs
the whole test suite and can be reproduced bit for bit.

## Auditing

The Windows build pins and checksums its toolchain sources (OpenSSL, curl)
and fixes timestamps, so two builds from the same commit and configuration
produce the same SHA-256. Compare your build with a published patch to check
that it contains exactly this code.
