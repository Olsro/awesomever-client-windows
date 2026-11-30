# AwesomEver Windows client patch: reproducible build and tests.
#
# Stages:
#   toolchain  pinned MinGW, OpenSSL and curl (checksums verified)
#   test       Linux unit tests + Windows test executables in /out/tests
#   payload    the injected DLL, built for one server (needs --build-context game-config=DIR)
#   package    image used by build.sh to compose the player's own executable
#
# No game file, private key or player credential enters any stage.
FROM debian:bookworm-slim AS toolchain
# Reproducible output: OpenSSL embeds this instead of the build date, and the
# DLL carries no link timestamp, so anyone can rebuild the same SHA-256.
ENV SOURCE_DATE_EPOCH=1767225600
RUN apt-get update && apt-get install -y --no-install-recommends \
    perl make gcc gcc-mingw-w64-i686 cmake ninja-build curl ca-certificates xz-utils libc6-dev \
    libcurl4-openssl-dev libssl-dev python3 python3-cryptography python3-venv \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN curl --fail --silent --show-error --proto '=https' \
    https://curl.se/download/curl-8.22.0.tar.xz -o curl.tar.xz \
    && echo "f7ef3ae8a22e521f289803fe93543eb64c329b58aa73a9e224dfd915a2a5f4f7  curl.tar.xz" | sha256sum -c - \
    && tar xf curl.tar.xz
# OpenSSL LTS. Schannel cannot reliably use ephemeral client keys (curl issue 17626).
RUN curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz -o openssl.tar.gz \
    && echo "603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a  openssl.tar.gz" | sha256sum -c - \
    && tar xf openssl.tar.gz \
    && cd openssl-3.5.9 \
    && perl Configure mingw --cross-compile-prefix=i686-w64-mingw32- \
       --prefix=/opt/openssl-i686 --libdir=lib no-shared no-module no-tests no-apps \
       no-docs no-comp no-dso no-engine no-autoload-config \
    && make -j4 build_libs && make install_dev
RUN cmake -S curl-8.22.0 -B curl-build -G Ninja \
    -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_C_COMPILER=i686-w64-mingw32-gcc \
    -DCMAKE_RC_COMPILER=i686-w64-mingw32-windres -DCMAKE_INSTALL_PREFIX=/opt/curl-i686 \
    -DBUILD_SHARED_LIBS=OFF -DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF \
    -DCURL_USE_SCHANNEL=OFF -DCURL_USE_OPENSSL=ON \
    -DOPENSSL_ROOT_DIR=/opt/openssl-i686 -DOPENSSL_USE_STATIC_LIBS=TRUE -DOPENSSL_INCLUDE_DIR=/opt/openssl-i686/include \
    -DOPENSSL_SSL_LIBRARY=/opt/openssl-i686/lib/libssl.a \
    -DOPENSSL_CRYPTO_LIBRARY=/opt/openssl-i686/lib/libcrypto.a -DCURL_USE_LIBPSL=OFF \
    -DCURL_USE_LIBSSH2=OFF -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF \
    -DHTTP_ONLY=ON -DCURL_DISABLE_LDAP=ON -DCURL_DISABLE_LDAPS=ON \
    && cmake --build curl-build --parallel 2 && cmake --install curl-build
RUN mkdir -p /out && cp /build/openssl-3.5.9/LICENSE.txt /out/OpenSSL-LICENSE.txt && cp /build/curl-8.22.0/COPYING /out/curl-LICENSE.txt \
    && python3 -m venv /opt/package-python && /opt/package-python/bin/pip install --no-cache-dir pefile==2024.8.26

FROM toolchain AS test
WORKDIR /src
COPY src/ ./
COPY test_fixtures/ /test-fixtures/
ARG SAN="-std=c11 -Wall -Wextra -Werror -g -fsanitize=address,undefined"
ARG WIN="i686-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O2"
ARG STATIC="/opt/curl-i686/lib/libcurl.a /opt/openssl-i686/lib/libssl.a /opt/openssl-i686/lib/libcrypto.a -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -lsecur32 -liphlpapi -static-libgcc -Wl,--nxcompat,--dynamicbase"
# Linux: authentication, clock correction, sessions and real loopback HTTPS.
RUN gcc $SAN native_identity.c test_native_identity.c -lcrypto -o /tmp/identity && /tmp/identity \
    && gcc $SAN native_identity.c native_auth_protocol.c test_native_auth_protocol.c -lcrypto -o /tmp/protocol && /tmp/protocol \
    && gcc $SAN native_identity.c native_auth_protocol.c test_native_auth_date.c -lcurl -lssl -lcrypto -o /tmp/date && /tmp/date \
    && gcc $SAN native_identity.c native_auth_protocol.c native_session.c test_native_session.c -lcrypto -o /tmp/session && /tmp/session \
    && gcc $SAN native_identity.c native_auth_protocol.c native_auth_transport.c test_native_auth_transport.c -lcurl -lssl -lcrypto -o /tmp/https \
    && gcc $SAN native_identity.c native_auth_protocol.c native_auth_transport.c native_session.c test_native_session_https.c -lcurl -lssl -lcrypto -o /tmp/session-https \
    && python3 test_native_auth_https.py /tmp/https /tmp/session-https
# Linux: portable helpers and the Ladder decoder/coordinator.
# test_embedded_image needs the owned executable: compiled here, run separately.
RUN gcc $SAN embedded_image.c test_embedded_image.c -o /out/av-embedded-image-tests \
    && gcc $SAN store_url.c test_store_url.c -o /tmp/store && /tmp/store \
    && gcc $SAN test_steam_startup.c -o /tmp/startup && /tmp/startup \
    && gcc $SAN system_announcement_frame.c test_system_announcement_frame.c -o /tmp/announcement && /tmp/announcement \
    && gcc -std=c99 -Wall -Wextra -Werror -g -fsanitize=address,undefined ladder_feed.c test_ladder_feed.c -o /tmp/feed && /tmp/feed /test-fixtures/ladder \
    && gcc -std=c99 -Wall -Wextra -Werror -g -fsanitize=address,undefined ladder_feed.c ladder_native_view.c test_ladder_native_view.c -o /tmp/view && /tmp/view /test-fixtures/ladder \
    && gcc -std=c99 -Wall -Wextra -Werror -g -fsanitize=address,undefined ladder_feed.c ladder_request.c ladder_native_view.c ladder_selection.c ladder_coordinator.c test_ladder_coordinator.c -o /tmp/coordinator && /tmp/coordinator /test-fixtures/ladder \
    && gcc -std=c99 -Wall -Wextra -Werror -g -fsanitize=address,undefined ladder_feed.c ladder_request.c ladder_native_view.c ladder_selection.c test_ladder_selection.c -o /tmp/selection && /tmp/selection /test-fixtures/ladder \
    && gcc -std=c99 -Wall -Wextra -Werror -g -fsanitize=address,undefined ladder_session.c test_ladder_session.c -o /tmp/ladder-session && /tmp/ladder-session \
    && gcc -std=c99 -Wall -Wextra -Werror -g -fsanitize=address,undefined test_ladder_image_guard.c -o /tmp/image-guard && /tmp/image-guard \
    && gcc $SAN -DAV_TLS_TEST_HOST tls_context.c test_tls_context.c -o /tmp/tls-context && /tmp/tls-context \
    && gcc $SAN -DAV_TLS_TEST_HOST tls_clock.c test_tls_clock.c -o /tmp/tls-clock && /tmp/tls-clock
# Python packaging tests. Owned-executable tests skip without AV_NATIVE_PACKAGE_INPUTS;
# test_embed_pe needs AV_EMBED_FIXTURE and runs separately.
RUN PYTHONDONTWRITEBYTECODE=1 /opt/package-python/bin/python -m unittest test_native_bps test_native_package 2>&1
# Windows test executables, to run on a Windows PC (each prints PASS).
RUN mkdir -p /out/tests && cd /out/tests \
    && $WIN -I/opt/openssl-i686/include -I/src /src/native_identity.c /src/native_auth_protocol.c /src/test_native_auth_protocol.c /opt/openssl-i686/lib/libcrypto.a -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -static-libgcc -o av-native-auth-protocol-tests.exe \
    && $WIN -I/opt/openssl-i686/include -I/src /src/native_identity.c /src/native_auth_protocol.c /src/native_session.c /src/test_native_session.c /opt/openssl-i686/lib/libcrypto.a -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -static-libgcc -o av-native-session-tests.exe \
    && $WIN -I/src /src/test_native_runtime.c -static-libgcc -o av-native-runtime-tests.exe \
    && $WIN -I/src /src/test_native_steam_tickets.c -ladvapi32 -static-libgcc -o av-native-steam-ticket-tests.exe \
    && for t in achievement_cache behavior_dispatch rotation_update name_compare overlay_position startup_migration upgrade_lookup config_keys live_manifest replay_chat_target; do \
         $WIN -I/src /src/test_$t.c -static-libgcc -o av-$t-tests.exe || exit 1; done \
    && $WIN -I/src /src/system_announcement.c /src/system_announcement_frame.c /src/test_system_announcement.c -static-libgcc -o av-system-announcement-tests.exe \
    && $WIN -I/src /src/test_ladder_leagues_idle.c -static-libgcc -o av-ladder-leagues-idle-tests.exe \
    && $WIN -I/src /src/test_ladder_leagues_memory.c -static-libgcc -o av-ladder-leagues-memory-tests.exe \
    && $WIN -I/src /src/test_ladder_public_metadata.c -static-libgcc -o av-ladder-public-metadata-tests.exe

FROM toolchain AS payload
WORKDIR /src
COPY src/ ./
COPY --from=game-config /native_game_config.h ./native_game_config.h
RUN i686-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -O2 -shared -nostartfiles -DCURL_STATICLIB -DAV_LADDER_STATIC -DAV_MEMORY_LAUNCH \
    -I/opt/openssl-i686/include -I/opt/curl-i686/include -I. \
    embedded_crt.c native_identity.c native_auth_protocol.c native_auth_transport.c native_session.c \
    native_steam_tickets.c native_runtime.c store_url.c native_game.c native_runtime_tls.c code_lifetime.c \
    tls_context.c tls_clock.c tls_handshake.c tls_memory.c tls_trust.c tls_memory_owned.c tls_loader.c tls_image_guard.c embedded_image.c \
    ws_recovery.c cloud_match_recovery.c replay_recovery.c system_announcement.c system_announcement_frame.c achievement_cache.c behavior_dispatch.c rotation_update.c name_compare.c startup_migration.c overlay_position.c config_keys.c live_manifest.c replay_chat_target.c \
    ladder_feed.c ladder_request.c ladder_transport.c ladder_identity.c ladder_worker.c \
    ladder_native_view.c ladder_selection.c ladder_native_delivery.c ladder_owned_image.c ladder_coordinator.c \
    ladder_bridge.c ladder_native_hooks.c ladder_ui.c ladder_leagues.c \
    ladder_session.c ladder_session_win.c ladder_startup.c \
    /opt/curl-i686/lib/libcurl.a /opt/openssl-i686/lib/libssl.a /opt/openssl-i686/lib/libcrypto.a \
    -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -lsecur32 -liphlpapi -static-libgcc \
    -Wl,--strip-all,--no-insert-timestamp,--nxcompat,--dynamicbase,--disable-auto-import,--disable-runtime-pseudo-reloc,--kill-at,--entry,_av_native_game_install@4 -o /out/awesomever_native_tls.dll

FROM payload AS package
ENTRYPOINT ["/opt/package-python/bin/python", "/src/native_package.py"]
