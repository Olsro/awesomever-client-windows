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
[docs/apply-bps.md](docs/apply-bps.md); unfamiliar terms are defined in the
plain-English [glossary](docs/glossary.md).

## Building for your own server

Everything server-specific is supplied at build time and is public: HTTPS
origins, the server's certificate authority and the SPKI pin of its bootstrap
key. Nothing in this repository identifies a particular server, and no private
key or player credential is ever needed or embedded. The production
awesomever.fr values are published in
[awesomever-server-public-certs](https://github.com/Olsro/awesomever-server-public-certs).

See [windows/README.md](windows/README.md) for the Docker build, which runs
the whole test suite and can be reproduced bit for bit.

## Reproducing the published patch

Any player can rebuild the exact package that awesomever.fr distributes and
compare it with their own download from <https://awesomever.fr/join>.

Requirements: Docker (Desktop), a POSIX shell (Linux, the macOS terminal, or
Git Bash on Windows) and your own `Awesomenauts.exe` — the Windows build
3280710 that Steam installs, SHA-256
`dd3648fe99ee2853ea90729c10c1867288e4ceca2314d07d9342d54d98237b9b`. No other
toolchain, compiler or interpreter is needed: everything the build uses is
pinned and checksummed inside Docker.

```sh
git clone https://github.com/Olsro/awesomever-client-windows.git
git clone https://github.com/Olsro/awesomever-server-public-certs.git
cd awesomever-client-windows/windows
./build.sh --server awesomever.fr \
           --authority ../../awesomever-server-public-certs/server-ca.pem \
           --pin 'sha256//lRcK9n3x0UyVUrkIk3wU3vjPJ1t4BUOZToRCPOlGX7U=' \
           --original '/path/to/your/Awesomenauts.exe' \
           --memory-launch --output out
```

The build writes `out/authenticated.zip`. Extract the `manual.zip` downloaded
from the server and compare: its `patch.zip` is the same file, byte for byte.

```sh
sha256sum out/authenticated.zip path/to/manual.zip.d/patch.zip
```

## Auditing

The Windows build pins and checksums its toolchain sources (OpenSSL, curl)
and fixes timestamps, so two builds from the same commit and configuration
produce the same SHA-256. Compare your build with a published patch to check
that it contains exactly this code.

## LLM usage
LLM models are used in AwesomEver for code gen, documentation, & writing tests.

AwesomEver is a solo-dev project and could not exist without LLM assistance considering the scale of the project.

## License

GPL-3.0-or-later; see [LICENSE](LICENSE).
