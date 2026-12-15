#!/bin/bash
# Builds the four static tls_probe binaries offline: Go standard library only, nothing downloaded.
# With GOFLAGS and PROBE_LDFLAGS unset the bytes match the release. Extra flags are appended (later linker
# flags win) and recorded in BUILDINFO.
# Must stay bash 3.2 compatible.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
command -v go >/dev/null || { echo "go 없음: Go 1.27 이상이 있어야 한다(crypto/mldsa)" >&2; exit 2; }
OUT=${PROBE_BIN_DIR:-$HERE/bin}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
gofl=-mod=mod; [ -n "${GOFLAGS:-}" ] && gofl="$gofl $GOFLAGS"
ldf='-s -w -buildid='; [ -n "${PROBE_LDFLAGS:-}" ] && ldf="$ldf $PROBE_LDFLAGS"
for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do
  os=${t%/*}; arch=${t#*/}
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local GOFLAGS="$gofl" GOWORK=off \
    go build -C "$HERE/probe" -trimpath -buildvcs=false -ldflags="$ldf" -o "$OUT/tls_probe-$os-$arch" .
  echo "built $OUT/tls_probe-$os-$arch"
done
if command -v shasum >/dev/null; then SUM="shasum -a 256"; else SUM="sha256sum"; fi
( cd "$OUT" && $SUM tls_probe-darwin-arm64 tls_probe-darwin-amd64 tls_probe-linux-amd64 tls_probe-linux-arm64 > SHA256SUMS )
{
  echo "go: $(go version)"
  echo "flags: GOPROXY=off CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=$gofl -trimpath -buildvcs=false -ldflags=$ldf"
  ( cd "$HERE/probe" && for f in go.mod *.go; do case $f in *_test.go) ;; *) $SUM "$f";; esac; done | sed 's/^/source: /' )
} > "$OUT/BUILDINFO"
cat "$OUT/SHA256SUMS"
