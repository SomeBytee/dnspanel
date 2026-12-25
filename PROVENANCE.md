# Bundled cores — provenance, hashes, licenses

dnspanel itself is original Go code written for this project. Since 1.1.0
it has one Go dependency, vendored in `vendor/` for reproducible CI builds:

| Dependency | Version | License | Used for |
|---|---|---|---|
| golang.org/x/crypto (+ x/sys indirect) | v0.41.0 (newest release supporting Go 1.23) | BSD-3-Clause | built-in SSH server (`x/crypto/ssh`) |

It supervises these upstream tunnel cores, bundled unmodified:

| Binary (in bundle `bin/`) | Upstream | Version / source | License |
|---|---|---|---|
| `dnstt-server`, `dnstt-client` | DNSTT by David Fifield — https://www.bamsoftware.com/software/dnstt/ | v1.20260501.0, built from official source with Go (static). amd64 built in the Nekoray-mod workspace; arm64 cross-compiled from the same source with `GOARCH=arm64`. | CC0 1.0 (public domain) |
| `slipstream-server`, `slipstream-client` | slipstream-rust by Mygod — https://github.com/Mygod/slipstream-rust (protocol: EndPositive/slipstream) | Prebuilt release `42e3e75` from https://github.com/AliRezaBeigy/slipstream-rust-deploy (upstream repo is archived and publishes no Linux server binary; the deploy repo builds it). Dynamically linked (glibc). | Apache-2.0 |

## SHA-256 of bundled cores

amd64:
```
97cce83b34ba59f0d17377466bf68e2da9b95357d6891e576e61202b8c631d9b  dnstt-server (amd64)
24558086d87492f86c7adf15c6020974ed2c9b6965823c231a1ce33157c1175e  dnstt-client (amd64)
e4363c228c0b5c6ab80a75726f87e40dba55eef6d4a148a839972a9e5fc977a5  slipstream-server (amd64)
677eb993a8033f1bbec1739b36c7d233b23da98f35b00e1d9181f7c0b994e0b1  slipstream-client (amd64)
```

arm64 (slipstream downloaded from the `42e3e75` release above and verified as
aarch64 ELF; not executed on arm64 hardware by us):
```
c2a4a806cc219767c1d7dd1dc7a8515482b7cc54006a2df1173693d0a2307ca9  slipstream-server (arm64)
ba8c0354d003fd61d797554c810bf6347e989b1d36fdcc4dfdaddd05a12b358a  slipstream-client (arm64)
```
DNSTT arm64 hashes are in the bundle's `SHA256SUMS.txt` (cross-compiled at
packaging time).

Notes:
- Slipstream binaries are third-party builds of an archived upstream. If you
  prefer, build slipstream-rust yourself and replace the files in
  `/opt/dnspanel/bin/` (same filenames), then `dnspanel restart`.
- DNSTT source: https://www.bamsoftware.com/git/dnstt.git
- Research with sources: see `RESEARCH.md`.
