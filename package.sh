#!/usr/bin/env bash
# Build release bundles: dist/dnspanel-<version>-linux-amd64.tar.gz (+arm64)
# and dist/dnspanel-<version>-source.zip
#
# Environment overrides (used by .github/workflows/release.yml):
#   VERSION         bundle version, default from version.txt (a leading "v" is stripped)
#   GO              go binary, default: local toolchain if present, else "go"
#   DNSTT_SRC       DNSTT source checkout; when set, dnstt-server/client are
#                   built from it for every arch (CI path)
#   SLIPSTREAM_DIR  directory holding slipstream-{server,client}-linux-<arch>
#                   for every arch (CI path)
#   ARCHES          space-separated arch list, default "amd64 arm64"
# Without the overrides it uses the maintainer's local workspace layout.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
if [ -z "${GO:-}" ]; then
  if [ -x "$HOME/workspace/nekoray-mod/toolchain/go/bin/go" ]; then
    GO="$HOME/workspace/nekoray-mod/toolchain/go/bin/go"
  else
    GO="go"
  fi
fi
VERSION="${VERSION:-$(cat "$ROOT/version.txt" 2>/dev/null || echo 1.1.0)}"
VERSION="${VERSION#v}"
ARCHES="${ARCHES:-amd64 arm64}"
DIST="$ROOT/dist"
mkdir -p "$DIST"
CORES_AMD64="${CORES_AMD64:-$HOME/workspace/nekoray-mod/build-cores}"
SLIP_ARM64="${SLIP_ARM64_DIR:-/tmp/sliparm}"

build_panel() { # arch outfile
  (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$1" "$GO" build -trimpath -ldflags="-s -w" -o "$2" ./cmd/dnspanel)
}
build_dnstt() { # arch name outfile
  local src="${DNSTT_SRC:-}"
  if [ -z "$src" ]; then
    src="$HOME/workspace/nekoray-mod/build-cores-src/dnstt"
    [ -d "$src" ] || src="$HOME/workspace/nekoray-mod/research-dns/src/dnstt"
  fi
  (cd "$src" && CGO_ENABLED=0 GOOS=linux GOARCH="$1" "$GO" build -trimpath -ldflags="-s -w" -o "$3" "./$2")
}

stage() { # arch
  local arch="$1"
  local dir="$DIST/stage-$arch"
  rm -rf "$dir"; mkdir -p "$dir/bin"
  build_panel "$arch" "$dir/dnspanel"
  if [ -n "${DNSTT_SRC:-}" ]; then
    build_dnstt "$arch" dnstt-server "$dir/bin/dnstt-server"
    build_dnstt "$arch" dnstt-client "$dir/bin/dnstt-client"
  elif [ "$arch" = amd64 ]; then
    cp "$CORES_AMD64/dnstt-server-linux" "$dir/bin/dnstt-server"
    cp "$CORES_AMD64/dnstt-client-linux" "$dir/bin/dnstt-client"
  else
    build_dnstt "$arch" dnstt-server "$dir/bin/dnstt-server"
    build_dnstt "$arch" dnstt-client "$dir/bin/dnstt-client"
  fi
  if [ -n "${SLIPSTREAM_DIR:-}" ]; then
    cp "$SLIPSTREAM_DIR/slipstream-server-linux-$arch" "$dir/bin/slipstream-server"
    cp "$SLIPSTREAM_DIR/slipstream-client-linux-$arch" "$dir/bin/slipstream-client"
  elif [ "$arch" = amd64 ]; then
    cp "$CORES_AMD64/slipstream/slipstream-server-linux-amd64" "$dir/bin/slipstream-server"
    cp "$CORES_AMD64/slipstream/slipstream-client-linux-amd64" "$dir/bin/slipstream-client"
  else
    cp "$SLIP_ARM64/slipstream-server-linux-arm64" "$dir/bin/slipstream-server"
    cp "$SLIP_ARM64/slipstream-client-linux-arm64" "$dir/bin/slipstream-client"
  fi
  cp "$ROOT/install.sh" "$ROOT/README.md" "$ROOT/RESEARCH.md" "$ROOT/PROVENANCE.md" "$ROOT/version.txt" "$dir/"
  chmod +x "$dir/install.sh" "$dir/dnspanel" "$dir/bin/"*
  (cd "$dir" && sha256sum dnspanel bin/* install.sh > SHA256SUMS.txt)
  tar -czf "$DIST/dnspanel-$VERSION-linux-$arch.tar.gz" -C "$DIST" "stage-$arch" \
    --transform "s|^stage-$arch|dnspanel-$VERSION-linux-$arch|"
  echo "built $DIST/dnspanel-$VERSION-linux-$arch.tar.gz"
}

for arch in $ARCHES; do
  stage "$arch"
done

# source zip (no bundled cores; provenance explains where they come from)
rm -f "$DIST/dnspanel-$VERSION-source.zip"
(cd "$ROOT" && zip -qr "$DIST/dnspanel-$VERSION-source.zip" \
  go.mod go.sum vendor version.txt cmd tests get.sh install.sh package.sh README.md RESEARCH.md PROVENANCE.md)
echo "built $DIST/dnspanel-$VERSION-source.zip"
(cd "$DIST" && sha256sum dnspanel-$VERSION-linux-*.tar.gz dnspanel-$VERSION-source.zip | tee SHA256SUMS.txt)
ls -lh "$DIST"/*.tar.gz "$DIST"/*.zip
