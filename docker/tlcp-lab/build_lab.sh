#!/usr/bin/env bash
# build_lab.sh -- portable (Linux/macOS/WSL) replacement for the authors' Windows build script.
# Builds every tlcp-lab image in dependency order, then starts the lab. The harness image's FROM
# references the target images, so builds must be sequential (do not use `docker compose build`).
#
#   cd docker/tlcp-lab
#   ./fetch_vendor.sh                 # once: download + verify pinned upstream sources into vendor/
#   ./build_lab.sh                    # build all images and `docker compose up -d`
#   ./build_lab.sh --skip-build       # only (re)start containers
#   ./build_lab.sh --down             # stop and remove containers (volumes kept)
#
# The harness exposes SSH (user `checker`, public-key only) on ${LAB_SSH_BIND:-127.0.0.1}:${LAB_SSH_PORT:-2222}.
# Provide your own key pair:  ssh-keygen -t ed25519 -N "" -f ./checker  (creates ./checker.pub, used by compose)
# Then run experiments, e.g.:
#   ssh -i ./checker -p 2222 checker@127.0.0.1 'bash /repo/docker/tlcp-lab/harness/run_all.sh'
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
CTX="$(cd "$LAB/../.." && pwd)"          # build context = repository root (Dockerfile COPY paths are relative to it)
LOCK="$LAB/versions.lock"
lock() { grep -E "^$1=" "$LOCK" | head -1 | cut -d= -f2-; }
cd "$LAB"
export LAB_SSH_BIND="${LAB_SSH_BIND:-127.0.0.1}" LAB_SSH_PORT="${LAB_SSH_PORT:-2222}" LAB_PUBKEY="${LAB_PUBKEY:-$LAB/checker.pub}"
[ "${1:-}" = "--down" ] && { docker compose down; exit 0; }
[ -s "$LAB_PUBKEY" ] || { echo "missing $LAB_PUBKEY (ssh-keygen -t ed25519 -N '' -f $LAB/checker)"; exit 2; }
if grep -rl $'\r' harness/*.sh targets/*/entrypoint.sh pki/*.sh >/dev/null 2>&1; then
  echo "CRLF line endings found in shell scripts; convert to LF first"; exit 2; fi
./fetch_vendor.sh --verify-only

b() { echo "== build $1"; docker build ${NOCACHE:+--no-cache} -t "$1" -f "$LAB/$2" "${@:3}" "$CTX"; }
if [ "${1:-}" != "--skip-build" ]; then
  b tlcp-lab/tongsuo:8.4.0      targets/tongsuo/Dockerfile   --build-arg TS_VERSION=8.4.0      --build-arg TS_SHA256="$(lock TONGSUO_840_SHA256)"
  b tlcp-lab/tongsuo:8.5.0-pre2 targets/tongsuo/Dockerfile   --build-arg TS_VERSION=8.5.0-pre2 --build-arg TS_SHA256="$(lock TONGSUO_850_SHA256)"
  b tlcp-lab/gotlcp:v1.5.0      targets/gotlcp/Dockerfile
  b tlcp-lab/gmssl:3.1.1        targets/gmssl/Dockerfile
  b tlcp-lab/openhitls:93c13fa  targets/openhitls/Dockerfile
  # RQ5 historical-CVE pairs (unmodified upstream releases)
  b tlcp-lab/openssl-legacy:1.0.2g targets/openssl-legacy/Dockerfile --build-arg OSSL_VERSION=1.0.2g --build-arg OSSL_SHA256="$(lock OPENSSL_102G_SHA256)"
  b tlcp-lab/openssl-legacy:1.0.2h targets/openssl-legacy/Dockerfile --build-arg OSSL_VERSION=1.0.2h --build-arg OSSL_SHA256="$(lock OPENSSL_102H_SHA256)"
  b tlcp-lab/gnutls-legacy:3.6.13  targets/gnutls-legacy/Dockerfile  --build-arg GNUTLS_VERSION=3.6.13 --build-arg GNUTLS_SHA256="$(lock GNUTLS_3613_SHA256)"
  b tlcp-lab/gnutls-legacy:3.6.14  targets/gnutls-legacy/Dockerfile  --build-arg GNUTLS_VERSION=3.6.14 --build-arg GNUTLS_SHA256="$(lock GNUTLS_3614_SHA256)"
  # openhitls-legacy / tls12craft are run ad hoc (no long-running service); image tags: TO VERIFY against harness scripts
  b tlcp-lab/openhitls-legacy:0.3.2 targets/openhitls-legacy/Dockerfile --build-arg OH_VERSION=0.3.2 --build-arg OH_SHA256="$(lock OPENHITLS_032_SHA256)" --build-arg OH_COMMIT="$(lock OPENHITLS_032_COMMIT)"
  b tlcp-lab/openhitls-legacy:0.3.3 targets/openhitls-legacy/Dockerfile --build-arg OH_VERSION=0.3.3 --build-arg OH_SHA256="$(lock OPENHITLS_033_SHA256)" --build-arg OH_COMMIT="$(lock OPENHITLS_033_COMMIT)"
  b tlcp-lab/tls12craft:latest      targets/tls12craft/Dockerfile
  b tlcp-lab/harness:latest         harness/Dockerfile
fi
docker compose up -d
sleep 3; docker compose ps --all
mkdir -p out
{ echo "{"; echo "  \"generated_at\": \"$(date -u +%FT%TZ)\", \"docker\": \"$(docker version --format '{{.Server.Version}}')\","
  echo "  \"images\": {"; first=1
  for i in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^tlcp-lab/'); do
    [ $first = 1 ] || echo ","; first=0
    printf '    "%s": "%s"' "$i" "$(docker image inspect "$i" --format '{{.Id}}')"
  done; echo; echo "  }"; echo "}"; } > out/build_env.local.json
echo "SSH: ssh -i ${LAB_PUBKEY%.pub} -p $LAB_SSH_PORT checker@$LAB_SSH_BIND"
