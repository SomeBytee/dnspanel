#!/usr/bin/env bash
# Build release bundles: dist/dnspanel-<version>-linux-amd64.tar.gz (+arm64)
# and dist/dnspanel-<version>-source.zip
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
GO="${GO:-$HOME/workspace/nekoray-mod/toolchain/go/bin/go}"
VERSION="1.0.0"
DIST="$ROOT/dist"
mkdir -p "$DIST"
CORES_AMD64="$HOME/workspace/nekoray-mod/build-cores"
SLIP_ARM64="${SLIP_ARM64_DIR:-/tmp/sliparm}"

build_panel() { # arch outfile
  (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$1" "$GO" build -trimpath -ldflags="-s -w" -o "$2" ./cmd/dnspanel)
}
build_dnstt() { # arch name outfile  (from official source in Nekoray workspace)
  local src="$HOME/workspace/nekoray-mod/build-cores-src/dnstt"
  [ -d "$src" ] || src="$HOME/workspace/nekoray-mod/research-dns/src/dnstt"
  (cd "$src" && CGO_ENABLED=0 GOOS=linux GOARCH="$1" "$GO" build -trimpath -ldflags="-s -w" -o "$3" "./$2")
}

stage() { # arch
  local arch="$1"
  local dir="$DIST/stage-$arch"
  rm -rf "$dir"; mkdir -p "$dir/bin"
  build_panel "$arch" "$dir/dnspanel"
  if [ "$arch" = amd64 ]; then
    cp "$CORES_AMD64/dnstt-server-linux" "$dir/bin/dnstt-server"
    cp "$CORES_AMD64/dnstt-client-linux" "$dir/bin/dnstt-client"
    cp "$CORES_AMD64/slipstream/slipstream-server-linux-amd64" "$dir/bin/slipstream-server"
    cp "$CORES_AMD64/slipstream/slipstream-client-linux-amd64" "$dir/bin/slipstream-client"
  else
    build_dnstt arm64 dnstt-server "$dir/bin/dnstt-server"
    build_dnstt arm64 dnstt-client "$dir/bin/dnstt-client"
    cp "$SLIP_ARM64/slipstream-server-linux-arm64" "$dir/bin/slipstream-server"
    cp "$SLIP_ARM64/slipstream-client-linux-arm64" "$dir/bin/slipstream-client"
  fi
  cp "$ROOT/install.sh" "$ROOT/README.md" "$ROOT/RESEARCH.md" "$ROOT/PROVENANCE.md" "$dir/"
  chmod +x "$dir/install.sh" "$dir/dnspanel" "$dir/bin/"*
  (cd "$dir" && sha256sum dnspanel bin/* install.sh > SHA256SUMS.txt)
  tar -czf "$DIST/dnspanel-$VERSION-linux-$arch.tar.gz" -C "$DIST" "stage-$arch" \
    --transform "s|^stage-$arch|dnspanel-$VERSION-linux-$arch|"
  echo "built $DIST/dnspanel-$VERSION-linux-$arch.tar.gz"
}

stage amd64
stage arm64

# source zip (no bundled cores; provenance explains where they come from)
rm -f "$DIST/dnspanel-$VERSION-source.zip"
(cd "$ROOT" && zip -qr "$DIST/dnspanel-$VERSION-source.zip" \
  go.mod cmd tests install.sh package.sh README.md RESEARCH.md PROVENANCE.md)
echo "built $DIST/dnspanel-$VERSION-source.zip"
(cd "$DIST" && sha256sum dnspanel-$VERSION-linux-amd64.tar.gz dnspanel-$VERSION-linux-arm64.tar.gz dnspanel-$VERSION-source.zip | tee SHA256SUMS.txt)
ls -lh "$DIST"/*.tar.gz "$DIST"/*.zip
