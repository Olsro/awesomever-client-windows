#!/bin/sh
# Build the AwesomEver Windows patch for one server, entirely inside Docker.
#
#   ./build.sh --server play.example.org --authority server-ca.pem \
#              --pin 'sha256//...=' [--original Awesomenauts.exe] [--memory-launch] [--output out]
#
# Only public values are embedded: HTTPS origins, the server's certificate
# authority and the SPKI pin of its bootstrap key. Without --original, only the
# injected DLL is produced. With the player's original Awesomenauts.exe (Windows
# build 3280710), the patched executable and its BPS package are produced too.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
server='' bootstrap_port=8444 game_port=8443 authority='' pin='' original='' output="$here/out" memory=''
usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --server) server=$2; shift 2;;
    --bootstrap-port) bootstrap_port=$2; shift 2;;
    --game-port) game_port=$2; shift 2;;
    --authority) authority=$2; shift 2;;
    --pin) pin=$2; shift 2;;
    --original) original=$2; shift 2;;
    --output) output=$2; shift 2;;
    --memory-launch) memory=--memory-launch; shift;;
    -h|--help) usage;;
    *) echo "Unknown option: $1" >&2; usage;;
  esac
done
[ -n "$server" ] && [ -n "$authority" ] && [ -n "$pin" ] || usage
[ -f "$authority" ] || { echo "Authority file not found: $authority" >&2; exit 1; }
[ -z "$original" ] || [ -f "$original" ] || { echo "Original executable not found: $original" >&2; exit 1; }

mkdir -p "$output"
output=$(cd "$output" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/config" "$work/inputs"
cp "$authority" "$work/inputs/authority.pem"

docker build --target toolchain -t awesomever-client-windows-toolchain "$here"
docker run --rm --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$here/src,target=/src,readonly" \
  --mount "type=bind,source=$work,target=/work" \
  awesomever-client-windows-toolchain python3 /src/build_game_config.py \
    --origin "https://$server:$bootstrap_port" --game-origin "https://$server:$game_port" \
    --authority /work/inputs/authority.pem --pin "$pin" --output /work/config/native_game_config.h

docker build --target package --build-context "game-config=$work/config" -t awesomever-client-windows "$here"
container=$(docker create awesomever-client-windows)
docker cp "$container:/out/awesomever_native_tls.dll" "$output/awesomever_native_tls.dll"
docker rm "$container" >/dev/null
cp "$work/config/native_game_config.h" "$output/native_game_config.h"

if [ -n "$original" ]; then
  cp "$original" "$work/inputs/Awesomenauts.exe"
  docker run --rm --user "$(id -u):$(id -g)" \
    --mount "type=bind,source=$work/inputs,target=/inputs,readonly" \
    --mount "type=bind,source=$work/config,target=/configuration,readonly" \
    --mount "type=bind,source=$output,target=/package" \
    awesomever-client-windows /inputs/Awesomenauts.exe /out/awesomever_native_tls.dll \
    /configuration/native_game_config.h "$server" "$game_port" /package ${memory:+"$memory"}
fi
echo "Built into $output"
