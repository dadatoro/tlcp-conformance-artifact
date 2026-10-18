#!/usr/bin/env bash
# fetch_vendor.sh -- download the pinned third-party sources for tlcp-lab into ./vendor/ and verify them
# against versions.lock / vendor/SHA256SUMS. The tarballs themselves are NOT shipped in this repository.
#
#   cd docker/tlcp-lab && ./fetch_vendor.sh            # fetch everything missing, then verify
#   ./fetch_vendor.sh --verify-only                    # only verify what is already in vendor/
#
# Status of each source (checked while preparing this artifact):
#   VERIFIED  = URL downloaded and its SHA-256 equals the locked digest
#   COMMIT    = URL is a GitHub commit/tag archive; the locked digest was taken from a file whose
#               top-level directory name may differ (e.g. "<repo>-main/" vs "<repo>-<sha>/"), so the
#               byte digest may not match even when the content is identical. We then fall back to
#               checking the commit id embedded in the archive (git get-tar-commit-id) against versions.lock.
#   TO VERIFY = URL pattern is the upstream convention but was not downloaded end-to-end here.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
V="$HERE/vendor"; mkdir -p "$V"
LOCK="$HERE/versions.lock"
lock() { grep -E "^$1=" "$LOCK" | head -1 | cut -d= -f2-; }
VERIFY_ONLY=0; [ "${1:-}" = "--verify-only" ] && VERIFY_ONLY=1
FAIL=0

fetch() {  # <file> <url>
  local f="$1" u="$2"
  [ -s "$V/$f" ] && return 0
  [ "$VERIFY_ONLY" = 1 ] && { echo "MISSING  $f"; FAIL=1; return 0; }
  echo "fetch    $f  <-  $u"
  curl -fL --retry 3 -o "$V/$f.part" "$u" && mv "$V/$f.part" "$V/$f" || { echo "DOWNLOAD FAILED $f"; rm -f "$V/$f.part"; FAIL=1; }
}
check() {  # <file> <sha256> [<expected-commit>]
  local f="$1" want="$2" commit="${3:-}"
  [ -s "$V/$f" ] || return 0
  local got; got="$(sha256sum "$V/$f" | cut -d' ' -f1)"
  if [ "$got" = "$want" ]; then echo "ok       $f"; return 0; fi
  if [ -n "$commit" ] && command -v git >/dev/null; then
    local c; c="$( (gzip -dc "$V/$f" | git get-tar-commit-id) 2>/dev/null || true)"
    if [ "$c" = "$commit" ]; then echo "ok(commit) $f  (sha256 differs from lock, embedded commit $c matches)"; return 0; fi
  fi
  echo "MISMATCH $f  want $want  got $got"; FAIL=1
}

GH=https://codeload.github.com
# ---- Tongsuo (TO VERIFY: lock digest came from a codeload tag archive; download was not completed here)
fetch "$(lock TONGSUO_840_TGZ)" "$GH/Tongsuo-Project/Tongsuo/tar.gz/refs/tags/8.4.0"
fetch "$(lock TONGSUO_850_TGZ)" "$GH/Tongsuo-Project/Tongsuo/tar.gz/refs/tags/8.5.0-pre2"
check "$(lock TONGSUO_840_TGZ)" "$(lock TONGSUO_840_SHA256)"
check "$(lock TONGSUO_850_TGZ)" "$(lock TONGSUO_850_SHA256)"
# ---- GmSSL 3.1.1 (VERIFIED)
fetch "$(lock GMSSL_TGZ)" "$GH/guanzhi/GmSSL/tar.gz/refs/tags/v3.1.1"
check "$(lock GMSSL_TGZ)" "$(lock GMSSL_SHA256)"
# ---- openHiTLS main snapshot (COMMIT; the lock file was a "main" branch archive)
fetch "$(lock OPENHITLS_TGZ)" "$GH/openhitls/openhitls/tar.gz/$(lock OPENHITLS_COMMIT)"
check "$(lock OPENHITLS_TGZ)" "$(lock OPENHITLS_SHA256)" "$(lock OPENHITLS_COMMIT)"
# ---- openHiTLS 0.3.2 / 0.3.3 + libboundscheck (CVE-2026-57826 controls)
#      tags: TO VERIFY tag names "openhitls-0.3.2"/"openhitls-0.3.3" (archive top dir is openHiTLS-openhitls-0.3.x/)
fetch openhitls-0.3.2.tar.gz "$GH/openhitls/openhitls/tar.gz/refs/tags/openhitls-0.3.2"
fetch openhitls-0.3.3.tar.gz "$GH/openhitls/openhitls/tar.gz/refs/tags/openhitls-0.3.3"
check openhitls-0.3.2.tar.gz "$(lock OPENHITLS_032_SHA256)" "$(lock OPENHITLS_032_COMMIT)"
check openhitls-0.3.3.tar.gz "$(lock OPENHITLS_033_SHA256)" "$(lock OPENHITLS_033_COMMIT)"
# libboundscheck (VERIFIED)
fetch libboundscheck-1ae16ab9.tar.gz "$GH/openeuler-mirror/libboundscheck/tar.gz/$(lock LIBBOUNDSCHECK_COMMIT)"
check libboundscheck-1ae16ab9.tar.gz "$(lock LIBBOUNDSCHECK_SHA256)" "$(lock LIBBOUNDSCHECK_COMMIT)"
# ---- legacy OpenSSL (lock digests = openssl.org/source/old/1.0.2/*.sha256; URL TO VERIFY from this host)
for v in g h q r; do
  fetch "openssl-1.0.2$v.tar.gz" "https://www.openssl.org/source/old/1.0.2/openssl-1.0.2$v.tar.gz"
done
check openssl-1.0.2g.tar.gz "$(lock OPENSSL_102G_SHA256)"
check openssl-1.0.2h.tar.gz "$(lock OPENSSL_102H_SHA256)"
check openssl-1.0.2q.tar.gz "$(lock OPENSSL_102Q_SHA256)"
check openssl-1.0.2r.tar.gz "$(lock OPENSSL_102R_SHA256)"
# ---- legacy GnuTLS (upstream publishes GPG signatures only; verify .sig yourself, then the locked sha256)
for v in 3.6.13 3.6.14; do
  fetch "gnutls-$v.tar.xz"     "https://www.gnupg.org/ftp/gcrypt/gnutls/v3.6/gnutls-$v.tar.xz"
  fetch "gnutls-$v.tar.xz.sig" "https://www.gnupg.org/ftp/gcrypt/gnutls/v3.6/gnutls-$v.tar.xz.sig"
done
check gnutls-3.6.13.tar.xz "$(lock GNUTLS_3613_SHA256)"
check gnutls-3.6.14.tar.xz "$(lock GNUTLS_3614_SHA256)"
# ---- Souffle 2.5 .deb (URL from versions.lock; TO VERIFY digest end-to-end)
fetch "$(lock SOUFFLE_DEB)" "$(lock SOUFFLE_DEB_URL)"
check "$(lock SOUFFLE_DEB)" "$(lock SOUFFLE_DEB_SHA256)"
# ---- GoTLCP v1.5.0 + `go mod vendor` (offline build input). The locked tarball was produced locally from the
#      Go module cache, so it is regenerated here. Module authenticity is checked by the Go toolchain against
#      GOTLCP_ZIPHASH (go.sum h1: hash). Byte-identical tar reproduction is TO VERIFY: if the sha256 differs,
#      check the module hash line printed below, then build with
#      --build-arg GOTLCP_TGZ_SHA256=<your digest> (targets/gotlcp/Dockerfile).
GT="$(lock GOTLCP_TGZ)"
if [ ! -s "$V/$GT" ] && [ "$VERIFY_ONLY" = 0 ]; then
  if command -v docker >/dev/null; then
    echo "build    $GT  (go mod download + vendor inside $(lock GO_IMAGE))"
    docker run --rm -v "$V:/v" -e GOFLAGS=-modcacherw "$(lock GO_IMAGE)" sh -euc '
      cd /tmp && go mod download -json gitee.com/Trisia/gotlcp@'"$(lock GOTLCP_VERSION)"' > dl.json
      grep -E "\"(Sum|Dir)\"" dl.json
      SUM=$(sed -n "s/.*\"Sum\": \"\(.*\)\".*/\1/p" dl.json); DIR=$(sed -n "s/.*\"Dir\": \"\(.*\)\".*/\1/p" dl.json)
      [ "$SUM" = "'"$(lock GOTLCP_ZIPHASH)"'" ] || { echo "MODULE HASH MISMATCH $SUM"; exit 3; }
      cp -r "$DIR" /tmp/gotlcp && chmod -R u+w /tmp/gotlcp && cd /tmp/gotlcp && go mod vendor
      cd /tmp && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="2026-07-10 12:00" -czf /v/'"$GT"' gotlcp'
  else
    echo "SKIP     $GT (needs docker or a local Go >= 1.25 toolchain; see comment above)"; FAIL=1
  fi
fi
check "$GT" "$(lock GOTLCP_TGZ_SHA256)"

# ---- our own patches (shipped in vendor/, pinned in vendor/SHA256SUMS)
( cd "$V" && sha256sum -c SHA256SUMS --ignore-missing ) || FAIL=1
[ "$FAIL" = 0 ] && echo "ALL OK" || { echo "SOME ITEMS FAILED OR NEED MANUAL VERIFICATION (see above)"; exit 1; }
