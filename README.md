# AwesomEver client patch (Windows)

Client-side patches that let the original **Awesomenauts** (Windows build
3280710, game version 4.7.2) connect to an AwesomEver community server. Each
player keeps their own copy of the game: no game file is included or
distributed.

The patch is injected into the player's own `Awesomenauts.exe` and published as
a BPS patch; only the executable changes. The macOS port lives in
[awesomever-client-mac](https://github.com/Olsro/awesomever-client-mac). Both
implement the same protocol: Steam-ticket bootstrap of a client certificate,
lease renewal, mutual TLS to the game server, the private Ladder, and the same
reliability fixes. They announce the same client revision
(`X-Awesomever-Client-Revision`), so a server can recognise outdated patches.

**Players:** the easiest way to play on awesomever.fr is the installer at
<https://awesomever.fr/join>. To patch your own copy by hand instead, see
[docs/apply-bps.md](docs/apply-bps.md).

## Building for your own server

Everything server-specific is supplied at build time and is public: HTTPS
origins, the server's certificate authority and the SPKI pin of its bootstrap
key. Nothing in this repository identifies a particular server, and no private
key or player credential is ever needed or embedded. The production
awesomever.fr values are published in
[awesomever-server-public-certs](https://github.com/Olsro/awesomever-server-public-certs).

See [windows/README.md](windows/README.md) for the Docker build, which runs
the whole test suite and can be reproduced bit for bit.

## Auditing

The Windows build pins and checksums its toolchain sources (OpenSSL, curl)
and fixes timestamps, so two builds from the same commit and configuration
produce the same SHA-256. Compare your build with a published patch to check
that it contains exactly this code.

## License

GPL-3.0-or-later; see [LICENSE](LICENSE).
