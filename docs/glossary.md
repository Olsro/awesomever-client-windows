# Glossary (plain English)

Short definitions of the terms used by this project, written for players.
Nothing here is needed to install or play; it is for anyone who wants to read
the code or the documentation and know exactly what the words mean.

**Awesomenauts, build 3280710** — the original Windows game, version 4.7.2,
as Steam installs it. Every player owns their own copy; this repository
contains none of it. The build number matters: the patch only applies to
that exact executable, identified by its SHA-256.

**Patch** — the modification that lets the game connect to an AwesomEver
community server instead of the original Ronimo services. It is code that
runs inside the game's own process.

**BPS patch** — the download format. A BPS file stores only the *differences*
between your original game file and the patched one. Applying it requires
your own copy of the game, which is why the download is small and contains no
game content. A BPS patcher (such as Flips) refuses to apply it to any other
file.

**Direct-game package (schema 5)** — the variant where the BPS is applied to
`Awesomenauts.exe` on disk and you launch the patched file. See
[apply-bps.md](apply-bps.md).

**Memory-launch package (schema 6)** — the variant currently published by
awesomever.fr. The BPS result is reconstructed and verified only in the
computer's memory, by a launcher, every time you play; the file on disk stays
the untouched original. Do not apply that BPS to a file.

**Native integration (the "DLL")** — the actual patch code, embedded inside
the game executable. It is not a separate plugin file that you install: in the
published package it lives inside the patched game image.

**Bootstrap** — the first step of signing in: the game sends Steam a request
carrying a **Steam ticket** (a proof from Steam that you own and are signed
into the account), and the server answers with a **client certificate** that
identifies this player on this server from now on.

**Certificate authority (CA)** — the small piece of cryptography that lets the
patch verify it is really talking to this server and not an impostor. The
server's public authority is published in
[awesomever-server-public-certs](https://github.com/Olsro/awesomever-server-public-certs).

**SPKI pin** — a short fingerprint of the server's bootstrap key. The patch
checks it in addition to the certificate chain, so even a wrongly issued
certificate cannot impersonate the server.

**Mutual TLS** — HTTPS where *both* sides prove who they are: the server with
its certificate, your game with the client certificate obtained at bootstrap.

**Lease, renewal, rotation** — the client certificate is only valid for a
limited time (a lease). The patch renews it while you play, rotates it to a
fresh key when the server asks, and can recover it after a long offline
period.

**Ladder (private Ladder)** — the ranking system of the community server.
The patch decodes the ranking pages the server sends and displays them in the
game's own ranking screens.

**Client revision** (`X-Awesomever-Client-Revision`) — a number each patch
sends with every request. The server can tell an outdated patch from a
current one, and the game can show a "please update" card.

**Original-bytes guard** — the safety rule of every modification in this
project: before changing anything in the game, the patch checks that the
original code bytes are exactly the expected ones. If they are not — for any
reason — that particular change is skipped and the game keeps its original
behaviour.

**Reproducible build** — building the same commit with the same configuration
produces the exact same bytes (same SHA-256), on any machine. This is what
lets any player rebuild the published patch and compare.

**SHA-256** — a checksum: a short fingerprint of a file. Two files with the
same SHA-256 are identical. Used everywhere here to let you verify downloads
and builds.

**manifest.json / receipt.json / SHA256SUMS** — plain files that come with a
build. `manifest.json` is the table of contents of the published package
(profile, server addresses, per-file SHA-256). `receipt.json` is the build
record (original, patched and patch SHA-256, CRC32, sizes). `SHA256SUMS`
lists the fingerprint of every file in the package so you can verify all of
them at once.

**Diagnostic codes** — if something does not match, the patch does not print
technical errors at you; it stops and changes nothing. Internally it records
small numbered codes (for example in `native_game.c`) that say exactly which
check failed; they never contain credentials, pointers or account data.
