# Windows patch

A DLL is embedded into the player's own `Awesomenauts.exe` (Windows build
3280710, SHA-256 `dd3648fe99ee2853ea90729c10c1867288e4ceca2314d07d9342d54d98237b9b`).
The result is published as a BPS patch; only the executable changes.

## Build

Requirements: Docker and a POSIX shell (on Windows, Git Bash from Git for
Windows).

```sh
./build.sh --server play.example.org \
           --authority server-ca.pem \
           --pin 'sha256//<base64 SPKI hash of the bootstrap key>=' \
           --original /path/to/Awesomenauts.exe \
           --output out
```

| Option | Meaning | Default |
| --- | --- | --- |
| `--server` | Host name or IPv4 of the server | required |
| `--bootstrap-port` | HTTPS port of the Steam bootstrap | 8444 |
| `--game-port` | HTTPS port of the game API | 8443 |
| `--authority` | Public PEM of the server's certificate authority | required |
| `--pin` | `sha256//…=` pin of the bootstrap TLS key | required |
| `--original` | Your original executable; omit to build only the DLL | — |
| `--memory-launch` | Build the schema-6 memory-launch package (see below) | off |
| `--output` | Output folder | `out` |

Compute the pin from the bootstrap certificate:

```sh
openssl x509 -in bootstrap.crt -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
```

The production awesomever.fr values (server, authority, pin) are published in
[awesomever-server-public-certs](https://github.com/Olsro/awesomever-server-public-certs).
Players who only want to install a published patch do not need this build: see
[docs/apply-bps.md](../docs/apply-bps.md).

Outputs: `awesomever_native_tls.dll`, the generated `native_game_config.h`,
and with `--original`: the patched `Awesomenauts.exe`, `authenticated.zip`
(BPS package with checksums and third-party notices) and `receipt.json`.

## Package profiles

Without `--memory-launch` the package is schema 5 (`windows-3280710-native-game-v1`):
the player applies the BPS to their `Awesomenauts.exe` and launches the patched
file directly ([how](../docs/apply-bps.md)).

With `--memory-launch` the package is schema 6 (`windows-3280710-native-memory-v1`):
the BPS result is reconstructed and verified only in memory by a launcher, and
the executable on disk stays the original. This is the profile currently
published by awesomever.fr. Building with the same values as the server
reproduces its published package bit for bit.

## Tests

```sh
docker build --target test .
```

Runs the Linux unit tests (authentication, clock correction, game TLS dates, sessions,
loopback HTTPS, Ladder decoder) and compiles the Windows test executables
into `/out/tests`; run those on a Windows PC, each prints `PASS`. Tests that
need the owned executable are skipped unless their input is supplied.

## Layout

All sources are in `src/`. `native_game.c` installs the hooks; each
`tls_*`, `native_*`, `ladder_*` and fix module guards the original bytes it
replaces and falls back to the original behaviour on any mismatch. Every
shipped module starts with a short plain-English comment saying what it does
for the player, and [../docs/glossary.md](../docs/glossary.md) defines the
project's terms.
`test_fixtures/ladder/` holds synthetic Ladder packets (no real players).
