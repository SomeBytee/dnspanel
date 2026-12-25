# DNSTT + Slipstream VPS server panel — research

Compiled 2026-12-25. Every bullet carries a source URL inline, except items
marked **[local]** which come from prior local research
(`~/workspace/nekoray-mod/research-dns/REPORT.md`) or locally verified binary
flags supplied with this task. Anecdotal / third-party claims are marked as
such. Anything not confirmed is collected at the end under
"Unverified / could not confirm".

Key shared fact first, because it drives the whole panel design:

- Neither DNSTT nor Slipstream exposes SOCKS5 itself; both are plain TCP
  forwards (local TCP listen port → DNS tunnel → one fixed TCP target
  configured on the server), so the local port only "speaks SOCKS5" if the
  server-side target is a SOCKS5 proxy, and neither carries UDP (TCP streams
  only) **[local]** — `~/workspace/nekoray-mod/research-dns/REPORT.md`.
- DNSTT upstream states the same: it "only hooks up a local TCP port with a
  remote TCP port (like netcat or `ssh -L`)" and "does not itself provide a
  SOCKS or HTTP proxy interface, but you can get the same effect by running a
  proxy on the tunnel server and having the tunnel terminate at the proxy" —
  https://github.com/gh4rib/dnstt (mirror of the upstream README; the
  official page https://www.bamsoftware.com/software/dnstt/ returned HTTP 403
  to the fetcher used here, see Unverified list).
- Slipstream likewise "acts as a TCP proxy server, tunneling the streaming
  data between a client and a server over DNS" —
  https://endpositive.github.io/slipstream/protocol.html

## 1. DNSTT (official, bamsoftware)

- Official project page: https://www.bamsoftware.com/software/dnstt/ and
  source `https://www.bamsoftware.com/git/dnstt.git` (David Fifield); latest
  known release **v1.20260501.0**, license **CC0 1.0 / public domain**
  **[local]**.
- Features per upstream README: works over DoH, DoT and plaintext UDP DNS;
  embeds a sequencing/session protocol (KCP + smux); encrypts and
  authenticates the tunnel end-to-end with a Noise protocol, separately from
  any DoH/DoT encryption — https://github.com/gh4rib/dnstt and
  https://github.com/net4people/bbs/issues/30

### Server flags

- Usage: `dnstt-server -gen-key [-privkey-file PRIVKEYFILE] [-pubkey-file PUBKEYFILE]`
  and `dnstt-server -udp ADDR [-privkey PRIVKEY|-privkey-file PRIVKEYFILE] DOMAIN UPSTREAMADDR`
  — https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-server
- `-gen-key` generates a persistent server keypair; by default the private
  and public keys are printed to stdout, or saved to files with
  `-privkey-file` / `-pubkey-file` —
  https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-server
- The private key can be given as a file (`-privkey-file server.key`) or as a
  64-hex-char string (`-privkey <hex>`) —
  https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-server
- `-udp ADDR` controls the address listening for incoming DNS queries, e.g.
  `-udp :53` or `-udp :5300` (with a port-53 redirect in front, see §7) —
  https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-server
- `-mtu N` controls the maximum size of response UDP payloads; queries that
  do not advertise requester support for responses of at least this size get
  a FORMERR; the man page says the default is `maxUDPPayload` —
  https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-server
- **MTU default = 1232** **[local]** (locally verified binary flags:
  `-gen-key` / `-udp` / `-mtu` / `-privkey(-file)` / `-pubkey-file`). A
  third-party deploy script also documents "MTU value (default: 1232)",
  range 512–1400, and the error `FORMERR: requester payload size 512 is too
  small (minimum 1232)` — https://github.com/Vauth/dnstt-deploy
  (third-party, not upstream).
- `DOMAIN` is the root of the DNS zone reserved for the tunnel (e.g.
  `t.example.com`); `UPSTREAMADDR` is the fixed TCP address tunnelled streams
  are forwarded to (e.g. SOCKS proxy `127.0.0.1:8000`, sshd `127.0.0.1:22`)
  — https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-server and
  **[local]**.
- Example: `dnstt-server -udp :53 -privkey-file server.key t.example.com 127.0.0.1:8000`
  — https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-server

### Client flags

- Usage: `dnstt-client [-doh URL|-dot ADDR|-udp ADDR] -pubkey-file PUBKEYFILE DOMAIN LOCALADDR`
  — https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-client
- Exactly one transport: `-doh https://resolver.example/dns-query`,
  `-dot resolver.example:853`, or `-udp resolver.example:53` —
  https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-client
- `-udp` is plaintext DNS via a recursive resolver **or directly to the
  dnstt-server** (explicitly supported, "for testing"; upstream warns direct
  mode "does not provide any covertness") **[local]** and
  https://github.com/gh4rib/dnstt
- Server public key as file (`-pubkey-file server.pub`) or 64-hex string
  (`-pubkey <hex>`); obtained from `dnstt-server -gen-key`; this pubkey
  pinning is the server authentication (Noise) — there is no TLS-cert check
  on the tunnel itself to relax **[local]** and
  https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-client
- `LOCALADDR` (e.g. `127.0.0.1:7000`) is the TCP address that listens and
  forwards connections over the tunnel —
  https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-client
- **Single resolver only** — upstream has no multi-resolver option **[local]**.
- `-utls SPEC`: in DoH/DoT modes the TLS fingerprint is camouflaged with uTLS
  by default, chosen randomly from a weighted distribution; `-utls` sets the
  distribution or a single fingerprint, e.g. `-utls '3*Firefox,2*Chrome,1*iOS'`,
  `-utls Firefox`, and `-utls none` disables uTLS (native Go `crypto/tls`
  fingerprint, "less covert but likely compatible with more servers") —
  https://pkg.go.dev/www.bamsoftware.com/git/dnstt.git/dnstt-client

### NS delegation setup (DNSTT wording; same shape for Slipstream)

- The server acts as authoritative nameserver for a delegated subdomain.
  Example with domain `example.com`, server IPs `203.0.113.2` /
  `2001:db8::2`: add `A tns.example.com → 203.0.113.2`,
  `AAAA tns.example.com → 2001:db8::2`, `NS t.example.com → tns.example.com`
  — https://github.com/gh4rib/dnstt
- The `tns` and `t` labels are arbitrary, but `tns` must **not** be a
  subdomain of `t` (everything under `t` is reserved for tunnel payload),
  and `t` should be short because the domain name consumes space in every
  DNS message — https://github.com/gh4rib/dnstt
- After delegation, a recursive resolver receiving a query for e.g.
  `aaaa.t.example.com` forwards it to the tunnel server —
  https://github.com/gh4rib/dnstt
- Upstream encoding (context for MTU/domain-length advice): data is
  base32-encoded into the query name (labels ≤63 bytes, total name ≤255
  bytes), QTYPE=TXT; responses carry raw data in TXT records; Slipstream
  follows the same encoding —
  https://endpositive.github.io/slipstream/protocol.html

### Making it a proxy (SOCKS-backend requirement)

- DNSTT is only a tunnel; to use it as a SOCKS/HTTP proxy, run a standard
  proxy on the server and forward the tunnel to it. Upstream examples: Ncat
  HTTP proxy, or SSH dynamic forwarding (`ssh -N -D 127.0.0.1:8000 …` on the
  server, tunnel upstream `127.0.0.1:8000`, client local port `7000`) —
  https://github.com/gh4rib/dnstt
- TCP-only: no TUN/TAP, no UDP **[local]** and https://github.com/gh4rib/dnstt

## 2. Slipstream — EndPositive (original C) + Mygod/slipstream-rust

- Original: EndPositive/slipstream (C + picoquic), docs at
  https://endpositive.github.io/slipstream/ ; Rust rewrite:
  https://github.com/Mygod/slipstream-rust — "High-performance multi-path
  covert channel over DNS", Apache-2.0, **archived** (public archive,
  deprecation notice in README), but it is the implementation the ecosystem
  (deploy scripts, GUIs, `dnst://` spec) uses **[local]** and
  https://github.com/Mygod/slipstream-rust
- Design: QUIC (multipath, picoquic) over DNS; data base32-encoded into the
  query name, raw data in TXT responses, no extra headers on top of QUIC;
  header overhead 24 bytes vs DNSTT's 59 —
  https://endpositive.github.io/slipstream/protocol.html
- QUIC's normal 1200-byte minimum Initial packet size is reduced on both
  ends depending on domain-name length (DNS messages are too small) —
  https://endpositive.github.io/slipstream/protocol.html
- Polling builds on DNSTT's reply-with-a-poll strategy, implemented as a new
  QUIC frame type; QUIC keep-alive is enabled so the server can push data
  while idle, and the keep-alive period "largely influences the
  server-to-client latency while idle and the number of packets sent while
  idle and should be manually tuned" —
  https://endpositive.github.io/slipstream/protocol.html
- Timings: resolvers may drop/retransmit if authoritative answers arrive too
  late (Unbound tracks RTT/variance), so the tunnel server must respond
  immediately and not buffer —
  https://endpositive.github.io/slipstream/protocol.html

### Congestion control notes

- Client side chooses the CC algorithm; when a resolver hits its rate limit
  it drops queries or answers without forwarding, so the design picks an
  algorithm balancing latency and loss signals (**DCUBIC** in picoquic) —
  https://endpositive.github.io/slipstream/protocol.html
- Server side disables congestion control entirely and removes the
  congestion window, so it always responds to incoming queries (the
  resolver's rate limit is assumed to be the bottleneck) —
  https://endpositive.github.io/slipstream/protocol.html
- Out-of-order delivery by resolvers (observed "by hundreds of packets") is
  ignored as a loss signal; only RACK signals count —
  https://endpositive.github.io/slipstream/protocol.html
- Multipath: each resolver is a separate QUIC path with its own RTT/loss/
  rate limit; multipath aggregates their bandwidth —
  https://endpositive.github.io/slipstream/protocol.html and
  https://endpositive.github.io/slipstream/
- Client-selectable algorithms in slipstream-rust: `-c bbr|dcubic`
  **[local]**; a third-party client notes "bbr paces sends smoother than
  slipstream's default, so a covert DNS flood trips the recursive resolver's
  rate-limit less" (anecdotal, third-party) —
  https://github.com/pavellizunov/vpnrouter/commit/27696a26b3f4340a5be12058ccacebe61b929591

### slipstream-server flags (Mygod/slipstream-rust)

Locally verified flag set **[local]**: `--dns-listen-host`, `--dns-listen-port`,
`--target-address`, `--fallback`, `--cert`, `--key`, `--reset-seed`,
`--domain`, `--max-connections`, `--idle-timeout-seconds`. Of these, the
README documents:

- Example: `slipstream-server --dns-listen-port 8853 --target-address 127.0.0.1:5201 --domain example.com --cert ./cert.pem --key ./key.pem --reset-seed ./reset-seed`
  — https://github.com/Mygod/slipstream-rust
- `--target-address` is the fixed TCP backend (SOCKS/SSH/Shadowsocks etc.)
  **[local]** and https://github.com/Mygod/slipstream-rust
- **Cert auto-generation:** "If the configured cert/key paths do not exist,
  the server auto-generates a self-signed ECDSA P-256 certificate (1000-year
  validity)" — https://github.com/Mygod/slipstream-rust
- `--reset-seed`: "If `--reset-seed` is omitted, the server will warn and
  stateless reset tokens will not persist across restarts" —
  https://github.com/Mygod/slipstream-rust
- `--domain` repeatability: **not confirmed** — no source found stating it
  can be repeated for multiple domains (see Unverified list). Panel should
  assume one domain per server instance until verified against `--help`.
- `--fallback`, `--max-connections`, `--idle-timeout-seconds`,
  `--dns-listen-host`: existence is **[local]**-verified; exact semantics/
  defaults were not confirmed from public docs fetched here (see Unverified
  list). One third-party installer uses `--max-connections 256` in a
  hardened systemd unit — https://github.com/kingczinner/legendary-invention
  (third-party).
- Also supports SIP003 plugin mode (Shadowsocks plugin) **[local]**; the
  `dnst://` spec references it at
  https://github.com/net2share/dnst-url-spec (README links
  `docs/sip003.md` in Mygod/slipstream-rust).

### slipstream-client flags

Locally verified flag set **[local]**: `--resolver` (repeatable),
`--authoritative`, `-c bbr|dcubic`, `-t` keep-alive, `--gso`, `--cert`
(pinning), `--tcp-listen-host`, `--tcp-listen-port`, `--domain`. Sources:

- Example: `slipstream-client --tcp-listen-port 7000 --resolver 127.0.0.1:8853 --domain example.com`;
  "You can also run the client against a resolver that forwards to the
  server" — https://github.com/Mygod/slipstream-rust
- `--resolver` / `-r` is repeatable for multipath over several resolvers
  **[local]**; deploy-script client table lists `--resolver`, `-r` as "DNS
  resolver address (your server IP or upstream options)" —
  https://github.com/Fox-Fig/slipstream-rust-plus-deploy (fork README,
  same table family as AliRezaBeigy's).
- `--authoritative <resolver>`: the given address is the authoritative
  server itself (direct mode, no recursive resolver); benchmarked separately
  as "Authoritative mode" — https://github.com/Mygod/slipstream-rust and
  **[local]**.
- `--tcp-listen-port` / `-l` default **5201**; `--keep-alive-interval` / `-t`
  default **400 ms**; `--gso` enables UDP Generic Segmentation Offload,
  disabled by default; `--domain` / `-d` required — client-options table in
  https://github.com/Fox-Fig/slipstream-rust-plus-deploy and the same table
  reproduced at https://@github.com/SireJeff/slipstreamGUI (note: one deploy
  README example shows a `--listen 127.0.0.1:1080` form that contradicts its
  own options table; treat as stale **[local]**).
- `--cert <file>` is optional server-cert pinning; omitted = self-signed
  accepted (the allowInsecure-equivalent; default-on = omit `--cert`) —
  **[local]**; a client guide example runs
  `slipstream-client --domain s.yourdomain.com --cert slipstream-cert.pem --resolver 1.1.1.1:53 --tcp-listen-host 127.0.0.1 --tcp-listen-port 1080`
  and then points apps at SOCKS5 `127.0.0.1:1080` —
  https://moav.sh/docs/CLIENTS/ (third-party).
- `--tcp-listen-host` sets the local listen address (e.g. `127.0.0.1`) —
  https://moav.sh/docs/CLIENTS/ and **[local]**.

### conntrack tuning (documented upstream)

- "For a public `slipstream-server` on port 53, tune conntrack above many
  distro defaults. Recommended baseline:
  `net.netfilter.nf_conntrack_max = 262144`,
  `net.netfilter.nf_conntrack_udp_timeout = 15`,
  `net.netfilter.nf_conntrack_udp_timeout_stream = 60`" —
  https://github.com/Mygod/slipstream-rust
- Sizing tiers from the same README: 1 GB RAM → `131072`; 2–4 GB → `262144`;
  8 GB+ → `524288`; keep steady-state `conntrack -C` below ~60% of
  `nf_conntrack_max` — https://github.com/Mygod/slipstream-rust

## 3. AliRezaBeigy/slipstream-rust-deploy — release assets (arm64 verdict)

**Verdict: YES — linux arm64/aarch64 prebuilt binaries exist for BOTH server
and client** in the latest release line, per the release notes plus the
deploy script's own asset-name construction (details below). Exact asset
names verified: `slipstream-server-linux-arm64` and
`slipstream-client-linux-arm64`.

- Latest release shown on the releases page: "Release for slipstream-rust
  commit 42e3e75 … prebuilt binaries for: **Linux**: x86_64 (amd64), ARM64
  (aarch64), ARM64 musl (aarch64-musl), ARMv7, RISC-V 64, MIPS64, MIPS64LE,
  MIPS, MIPSLE; **Windows**: x86_64 (amd64); **macOS**: ARM64 (Apple
  Silicon), Intel x86_64" —
  https://github.com/AliRezaBeigy/slipstream-rust-deploy/releases
- Previous releases (commits efd78e3, bc772dd) list the same Linux set minus
  arm64-musl; older ones (af38c2b, 6446de7) only Linux x86_64 / Windows
  x86_64 / macOS ARM64+Intel —
  https://github.com/AliRezaBeigy/slipstream-rust-deploy/releases
- The releases page text fetched here does **not** enumerate individual
  asset filenames; exact names below come from the deploy script and README
  tables, not from a release-asset listing (see Unverified list).
- Server asset naming is in the deploy script itself: `get_asset_name()`
  maps `arm64|aarch64` → `linux-arm64` (also `x86_64|amd64` → `linux-amd64`,
  `armv7l|armhf` → `linux-armv7`, `riscv64` → `linux-riscv64`, `mips64` →
  `linux-mips64`, `mips64el` → `linux-mips64le`, `mips` → `linux-mips`,
  `mipsel` → `linux-mipsle`, darwin arm64 → `darwin-arm64`), and the
  download is `binary_name="slipstream-server-${asset_name}"` from
  `https://github.com/AliRezaBeigy/slipstream-rust-deploy/releases/latest/download`
  (or the tagged equivalent) — i.e. **`slipstream-server-linux-arm64`** —
  https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh
- Client asset naming from the README "Download Client Binaries" table:
  Linux (ARM64) → **`slipstream-client-linux-arm64`** (table reproduced in a
  fork of the same README) — https://@github.com/SireJeff/slipstreamGUI ;
  corroborated by the release-notes platform list above —
  https://github.com/AliRezaBeigy/slipstream-rust-deploy/releases
- Other exact client names verified: `slipstream-client-linux-amd64`
  (`curl -Lo slipstream-client https://github.com/AliRezaBeigy/slipstream-rust-deploy/releases/latest/download/slipstream-client-linux-amd64`)
  and `slipstream-client-windows-amd64.exe` — README quick-start reproduced
  at https://@github.com/anonvector/slipstream-rust-deploy and **[local]**
  (Windows exe needs the MSVC VC++ redistributable **[local]**).
- Exact asset names for linux arm64-**musl**, macOS Intel, and the
  darwin client/server split were **not** verified (script's
  `get_asset_name()` has no musl or darwin-x86_64 case) — see Unverified
  list. Source: https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh
- If no prebuilt binary matches the arch, the script installs Rust + cmake +
  pkg-config + OpenSSL headers and builds from source (10–30 min) —
  https://@github.com/anonvector/slipstream-rust-deploy (README) and
  https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh

### SOCKS/Dante mode and other deploy-script behaviour

- Tunnel modes: **SOCKS mode** sets up an integrated Dante SOCKS5 proxy
  listening on `127.0.0.1:1080`; SSH mode tunnels to the SSH service
  (default port 22); Shadowsocks mode tunnels to a local Shadowsocks server
  — https://@github.com/anonvector/slipstream-rust-deploy and
  https://github.com/Fox-Fig/slipstream-rust-plus-deploy
- In the script, SOCKS mode installs `dante-server`, writes
  `/etc/danted.conf`, enables/restarts the `danted` service, and the
  slipstream target port becomes `1080` —
  https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh
- SOCKS auth is optional in the script (username/password prompts;
  `SOCKS_AUTH_ENABLED`) —
  https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh
- Port layout: server listens on UDP `5300` (`SLIPSTREAM_PORT="5300"`) and
  iptables NAT redirects UDP 53 → 5300
  (`iptables -t nat -I PREROUTING -i "$interface" -p udp --dport 53 -j REDIRECT --to-ports "$SLIPSTREAM_PORT"`,
  plus INPUT accept for 5300; IPv6 equivalents; persistence via
  iptables-persistent / iptables-services / a restore service, UFW-aware) —
  https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh
- Certificates: the script generates its own RSA-2048 self-signed cert with
  openssl (`-days 365 -subj "/CN=slipstream"`) into `/etc/slipstream-rust/`
  rather than relying on slipstream-server's auto-generation, reusing
  existing cert/key if present (key chmod 600) —
  https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh
- **sysctl/conntrack tuning in the deploy script: none found** — the script
  text contains no `sysctl` or `conntrack` references (checked by searching
  the full script). Use the upstream Mygod conntrack baseline in §2 instead.
  Source: https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh
- DNS records the deploy README asks for: `A ns.example.com → 203.0.113.2`
  and `NS s.example.com → ns.example.com`, with a "DNS propagation can take
  up to 24 hours" warning — http://githot.net/projects/AliRezaBeigy/slipstream-rust-deploy
  (mirror of the README).

## 4. `dnst://` URL spec (net2share/dnst-url-spec v1.0)

- Repo: https://github.com/net2share/dnst-url-spec (MIT, "Stable — v1.0");
  formal spec: https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md ;
  examples: https://github.com/net2share/dnst-url-spec/blob/main/EXAMPLES.md
- Scope transports: `dnstt`, `vaydns`, `slipstream`, `masterdns`; backends:
  `socks`, `ssh`, `shadowsocks`, `custom` (arbitrary TCP forwarding, e.g.
  VLESS/VMESS). IP-level tunnels (iodine) explicitly out of scope —
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- **Human-readable grammar:** `dnst://<domain>/<transport>/<backend>?<params>#<tag>`
  where domain is the NS-delegated tunnel name in the authority position,
  transport/backend form the path, params are a URL-encoded query string,
  and the optional tag is the fragment (display label only, percent-encoded
  if needed, not a unique ID) —
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- **Base64-JSON form:** `dnst://<base64url-encoded JSON>` (no padding,
  RFC 4648 §5), JSON shape
  `{"tag": "...", "transport": {"type": "...", "domain": "...", ...}, "backend": {"type": "...", ...}}`;
  a parser distinguishes the forms by whether a `/` appears after `dnst://`
  (human-readable) or not (base64-JSON) —
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- A compliant client MUST parse both forms; a generator SHOULD emit both;
  the forms are semantically equivalent and round-tripping MUST preserve
  the configuration —
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- Transport params: `pubkey` (64-char hex; dnstt/vaydns), `cert`
  (base64url(DER); slipstream, **may be omitted**), plus vaydns-only
  `record-type`, `dnstt-compat`, `clientid-size`, `idle-timeout`,
  `keepalive`, and masterdns `mkey` / `encryption` —
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- Backend params: `user` (socks/ssh), `password` (socks/ssh/shadowsocks —
  same name reused across layers), `pk` (ssh private key, base64url of the
  PEM body), `method` (shadowsocks, e.g. `aes-256-gcm`) —
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- `cert` encoding: base64url of the raw DER bytes = PEM body with newlines
  stripped and `+`/`/` → `-`/`_`, no `=` padding; reverse by restoring
  alphabet/padding and re-wrapping in `-----BEGIN CERTIFICATE-----` at 64
  chars/line (or feed DER directly). In the JSON form, `cert`/`pk` are PEM
  strings as-is —
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- **Unknown-param rule:** a conforming client "**MUST ignore unknown
  parameters (forward compatibility)**" and SHOULD validate required fields
  before connecting; generators MUST omit fields not applicable to the
  chosen transport/backend —
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- Examples: `dnst://t.example.com/dnstt/socks?pubkey=ab3f...c8#my-tunnel`;
  `dnst://a.example.com/slipstream/socks#my-tunnel` (no cert);
  `dnst://a.example.com/slipstream/socks?cert=MIIBkTCB...#my-tunnel`;
  `dnst://t.example.com/dnstt/ssh?pubkey=...&user=tunnel&password=...#my-tunnel`
  — https://github.com/net2share/dnst-url-spec/blob/main/EXAMPLES.md
- **Gap for panel use:** the spec has **no resolver parameter** — resolver
  choice is treated as client-local. Adding a non-standard `dns=` /
  `resolver=` param on export is forward-compatible because parsers must
  ignore unknown params **[local]** and
  https://github.com/net2share/dnst-url-spec/blob/main/SPEC.md
- Adopters named in the README: DNSTM (since v0.8.0), DNSTC; Hiddify,
  SlipNet, SlipGate listed as planned —
  https://github.com/net2share/dnst-url-spec

## 5. Slipstreamplus link formats

- Source: https://github.com/payeh/Slipstreamplus/ (Windows GUI, v1.1.5
  2026-03-03; DNSTT links standardized to `DNSTT://` with 2 slashes in
  v1.1.1).
- **Slipstream:** `SLIPSTREAM://<DOMAIN>:53?dns=<DNS_IP>[,<DNS_IP>...]#<REMARKS>`
  e.g. `SLIPSTREAM://s.example.com:53?dns=1.2.3.4#My%20Server`; with SOCKS
  auth + multi-DNS:
  `SLIPSTREAM://user:pass@s.example.com:53?dns=8.8.8.8,1.1.1.1,9.9.9.9#My%20Server`
  — https://github.com/payeh/Slipstreamplus/
- **DNSTT:** `DNSTT://<PUBLIC_KEY_HEX>@<DOMAIN>:53?dns=<DNS_IP>#<REMARKS>` —
  https://github.com/payeh/Slipstreamplus/
- Here `dns=` is the **resolver** list the user must supply (a working
  resolver IP, or the server IP itself for authoritative/direct mode);
  Slipstream links support multiple resolvers, DNSTT format shows one
  **[local]** and https://github.com/payeh/Slipstreamplus/
- Remarks are required for proxy configs in that app; proxy auth
  (username/password) is SOCKS5 auth —
  https://github.com/payeh/Slipstreamplus/

## 6. Public resolvers: TXT passage, rate limits, DoH/DoT endpoints

Only sourced claims; anecdotal items marked. No provider publishes a
"tunneling supported" statement — TXT passage below is inferred only from
documented record-type support / response-size behaviour, not from any
provider endorsement.

### Google Public DNS (8.8.8.8 / 8.8.4.4)

- DoH endpoint `https://dns.google/dns-query` (RFC 8484, GET+POST; JSON API
  at `https://dns.google/resolve`); DoT hostname `dns.google` port 853 —
  https://developers.google.com/speed/public-dns/docs/secure-transports?authuser=0
  and https://developers.google.com/speed/public-dns/docs/doh/#methods
- Rate limit (official): default **1500 QPS per client IP** (IPv4, or IPv6
  /64); short bursts above the limit are allowed; sustained excess may be
  throttled; troubleshooting page says check whether you exceed **1000
  queries/second**, "which can trigger rate limiting", and ≥1% unanswered
  queries is the symptom to investigate —
  https://developers.google.com/speed/public-dns/docs/isp and
  https://developers.google.com/speed/public-dns/docs/troubleshooting
- Response size: Google limits UDP response size it will accept; it has
  specified an EDNS buffer size of **1400** in outgoing queries since June
  2021 (chose 1400 over the DNS Flag Day 1232 suggestion) —
  https://www.mail-archive.com/dns-operations@lists.dns-oarc.net/msg07518.html
  (Google engineer's list post) and
  https://developers.google.com/speed/public-dns/docs/troubleshooting/domains
- TXT queries are a documented diagnostic (`dig -t TXT test.dns.google.com. @dns.google.`)
  — https://developers.google.com/speed/public-dns/docs/troubleshooting

### Cloudflare 1.1.1.1

- Endpoints (official table): unfiltered IPv4 `1.1.1.1` / `1.0.0.1`, DoH
  `https://cloudflare-dns.com/dns-query`, DoT `one.one.one.one` (port 853);
  malware variant DoH `https://security.cloudflare-dns.com/dns-query`, DoT
  `security.cloudflare-dns.com`; family variant
  `https://family.cloudflare-dns.com/dns-query` / `family.cloudflare-dns.com`
  — https://developers.cloudflare.com/1.1.1.1/infrastructure/network-operators
  and https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-tls/
- DoH supports POST and GET wireformat, GET JSON; one DNS query per HTTP
  request; HTTP/2+ recommended for concurrency —
  https://developers.cloudflare.com:8443/1.1.1.1/encryption/dns-over-https/make-api-requests/
- Rate limit: **no official per-client QPS number found**. Anecdotal: a
  2018-era community thread has a Cloudflare reply "We do not rate limit.
  You should be able to send 10QPS pretty easily" in response to a 10 QPS
  complaint, with other users reporting throttling-like behaviour —
  https://community.cloudflare.com/t/1-1-1-1-rate-limiting/39290
  (anecdotal, old; do not treat as a current guarantee).
- Response size (anecdotal/community): 1.1.1.1 sends EDNS max UDP response
  size **1232 bytes** to authoritative servers and truncates internally
  beyond that — https://community.cloudflare.com/t/19-rows-of-txt-for-zoho-dot-com-instead-of-25/957207/6
  (community post, not official docs). This is consistent with DNSTT's
  1232 default MTU **[local]**.

### Quad9 (9.9.9.9)

- Endpoints (official): secure `9.9.9.9` / `149.112.112.112`, DoT
  `dns.quad9.net`, DoH `https://dns.quad9.net/dns-query`; unsecured
  `9.9.9.10` / `dns10.quad9.net` / `https://dns10.quad9.net/dns-query`;
  ECS variants `dns11`/`dns12`; alternate ports: plaintext 9953, DoT 8853 —
  https://docs.quad9.net/services/ and https://quad9.net/support/faq/
- Quad9 DoH **disabled HTTP/1.1 globally on 2025-12-15** — DoH clients must
  support HTTP/2 — https://docs.quad9.net/FAQs/ (relevant if a DNSTT client
  DoH stack is HTTP/1.1-only; unverified for dnstt-client specifically).
- Rate limit: **no official published per-client limit found**; a
  third-party comparison describes Quad9 limits as "Unpublished" —
  https://www.dnsium.com/blog/quad9-vs-dnsium (third-party). Anecdotal
  resolver-scanning guides recommend much lower self-imposed rates for
  Quad9 (e.g. 5–10 or 30–50 QPS) than for Google/Cloudflare —
  https://deepwiki.com/Ground-Zerro/DomainMapper/7.2-performance-tuning
  (anecdotal, about scanning, not tunneling).

### General resolver behaviour relevant to tunneling

- When a resolver hits its rate limit it "drops or responds to the client
  without forwarding the message to the server" — this is the loss signal
  Slipstream's CC is designed around —
  https://endpositive.github.io/slipstream/protocol.html
- Resolvers may deliver DNS messages out of order "by hundreds of packets"
  (preliminary testing) —
  https://endpositive.github.io/slipstream/protocol.html
- Without EDNS0, UDP DNS responses cap at 512 bytes and truncate (TC bit);
  EDNS0 lets clients advertise larger buffers (commonly up to 4096), and
  major resolvers honour it — https://infratally.com/articles/dns-edns0-txt-records/
  (third-party explainer). TXT character-strings are ≤255 bytes each
  (RFC 1035) — https://www.mxtoolbox.eu/blog/dns-txt-record-size-limits-multi-string-email-authentication
  (third-party).
- A third-party emulator benchmark (Soar project, not DNSTT/Slipstream
  upstream) reports slipstream-rust 100 KB-fetch throughput of 91 KB/s
  "realistic", 57 KB/s at 10% loss each way, 63 KB/s with rate-limited
  resolvers, and notes slipstream "falls over when resolvers truncate, die
  or rate-limit" — https://github.xiaohuzi123231346.workers.dev/hiddify/soar
  (third-party emulator, median of 3 runs; treat as indicative only).

## 7. systemd-resolved stub listener conflict (127.0.0.53:53)

- systemd-resolved provides a local DNS stub listener on **127.0.0.53** (and
  127.0.0.54, a limited proxy) port 53, UDP+TCP; 127.0.0.53 is the
  full-featured stub — https://www.freedesktop.org/software/systemd/man/261/systemd-resolved.service.html
  and https://www.freedesktop.org/software/systemd/man/253/resolved.conf.html
- `DNSStubListener=` takes a boolean or `udp`/`tcp`; note "the DNS stub
  listener is turned off implicitly when its listening address and port are
  already in use" — https://www.freedesktop.org/software/systemd/man/253/resolved.conf.html
- `/etc/resolv.conf` modes: symlink to `/run/systemd/resolve/stub-resolv.conf`
  (lists only 127.0.0.53 + search domains; recommended default), static
  `/usr/lib/systemd/resolv.conf` (127.0.0.53 only), or symlink to
  `/run/systemd/resolve/resolv.conf` (lists all known upstream DNS servers,
  bypassing the stub) —
  https://www.freedesktop.org/software/systemd/man/261/systemd-resolved.service.html
- **Exact fix to free port 53 while keeping resolved** (drop-in + symlink
  repoint + restart):
  1. `mkdir -p /etc/systemd/resolved.conf.d` and write
     `/etc/systemd/resolved.conf.d/<name>.conf` containing
     `[Resolve]` / `DNSStubListener=no` (editing the main
     `/etc/systemd/resolved.conf` `[Resolve]` section also works; drop-ins
     survive package upgrades) —
     https://anto.online/how-to-enable-and-disable-systemd-resolved-on-ubuntu/
     and https://elihole.com/blog/free-port-53-systemd-resolved/
     (third-party guides; option itself is from the systemd man page above).
  2. Repoint `/etc/resolv.conf` **before** restarting, otherwise the host
     loses name resolution (it still points at the disappearing stub):
     `ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf` —
     https://anto.online/how-to-enable-and-disable-systemd-resolved-on-ubuntu/
  3. `systemctl restart systemd-resolved`; afterwards 127.0.0.53/127.0.0.54
     no longer answer and another daemon can bind port 53; resolved keeps
     running for NSS/D-Bus and per-link DNS —
     https://anto.online/how-to-enable-and-disable-systemd-resolved-on-ubuntu/
- Why it conflicts at all: the stub holds specific loopback addresses on
  port 53, and the kernel refuses a wildcard `0.0.0.0:53` bind while any
  specific address on that port is taken —
  https://elihole.com/blog/free-port-53-systemd-resolved/ (third-party).
- Alternatives that avoid touching resolved: bind the tunnel server to the
  VPS's public IP specifically (not wildcard), or listen on a high port
  (e.g. 5300) with an iptables UDP 53→5300 redirect — the latter is what
  AliRezaBeigy's deploy script does (§3) —
  https://raw.githubusercontent.com/AliRezaBeigy/slipstream-rust-deploy/master/slipstream-rust-deploy.sh
  and https://elihole.com/blog/free-port-53-systemd-resolved/
- Caution: check `ls -l /etc/resolv.conf` first; if it is a regular file
  (not a symlink) or lists fixed resolvers, back it up before repointing —
  https://www.mdmhost.com/guides/systemd-resolved-dnsstublistener-port-53
  (third-party).

## 8. Cloudflare DNS delegation specifics

- NS records in the Cloudflare dashboard are needed only for "subdomain
  setup or delegating subdomains outside of Cloudflare"; an NS record
  "indicates which server should be used for authoritative DNS" for that
  subdomain — https://developers.cloudflare.com:8443/dns/manage-dns-records/reference/dns-record-types/
- Delegation limits: Cloudflare supports up to **10 NS records per
  delegation name**; RFC 1912 best practice is ≤7 —
  https://developers.cloudflare.com:8443/dns/manage-dns-records/reference/dns-record-types/
- Only A, AAAA and CNAME records can be proxied; all other types (NS, MX,
  TXT…) are always DNS-only. When a record is **DNS-only** (grey cloud),
  Cloudflare returns the actual origin IP and does not route traffic
  through its network; when **Proxied** (orange cloud) it returns Cloudflare
  anycast IPs and proxies HTTP/HTTPS —
  https://developers.cloudflare.com/dns/proxy-status/?cf_page=topaz-policy-engine-design%2F
- Therefore the **A/AAAA record for the NS hostname** (e.g.
  `tns.example.com` / `ns.example.com`) **must be DNS-only (grey cloud)**:
  if proxied, resolvers would be sent to Cloudflare edge IPs instead of the
  VPS, and UDP/53 tunnel traffic would never reach the tunnel server.
  (Inference from the two official facts above + DNSTT delegation shape in
  §1; Cloudflare's own guidance is that DNS-only is for records/services
  "not compatible with Cloudflare's HTTP proxy" —
  https://developers.cloudflare.com/dns/proxy-status/?cf_page=topaz-policy-engine-design%2F )
- TTL: proxied records have fixed TTL **Auto = 300 s** (not editable);
  DNS-only records can choose 60 s–1 day (non-Enterprise; 30 s Enterprise),
  Auto = 300 s — https://developers.cloudflare.com/dns/manage-dns-records/reference/ttl/
- TTL advice for the panel (derived, marked as advice not provider claim):
  use Auto/300 s (or 60 s while testing) on the NS-hostname A record and
  the delegation NS record so IP changes / mistakes propagate in minutes;
  raise later only if the VPS IP is stable. Basis: TTL "controls how long
  each record is cached and how long it takes for record updates to reach
  end users" — https://developers.cloudflare.com/dns/manage-dns-records/reference/ttl/
- Concrete record set for a Cloudflare-hosted zone (combining §1/§3 shapes):
  `A ns → <VPS IPv4>` DNS-only, optional `AAAA ns → <VPS IPv6>` DNS-only,
  `NS t → ns.example.com`, `NS s → ns.example.com` (separate tunnel
  subdomains per protocol; each tunnel instance needs its own subdomain —
  https://@github.com/anonvector/slipgate, third-party manager README).
  Do **not** put the NS hostname under a delegated tunnel subdomain (§1) —
  https://github.com/gh4rib/dnstt

## 9. Rate-limiting / MTU / performance expectations (sourced numbers only)

- DNSTT response MTU default **1232** bytes; lower it (e.g. toward 512) if
  the path/resolver only advertises smaller EDNS buffers, at a performance
  cost; FORMERR tells you the requester's advertised size **[local]** and
  https://github.com/Vauth/dnstt-deploy (third-party ranges: 512–1400,
  "stable/fast 1400, standard 1232, unstable 1200, restricted mobile 512" —
  third-party advice, not upstream).
- Resolver EDNS ceilings that interact with that MTU: Google advertises
  1400 to authoritative servers —
  https://www.mail-archive.com/dns-operations@lists.dns-oarc.net/msg07518.html ;
  Cloudflare reportedly 1232 (community, anecdotal) —
  https://community.cloudflare.com/t/19-rows-of-txt-for-zoho-dot-com-instead-of-25/957207/6
- Google per-IP rate limit **1500 QPS** default (1000 QPS = investigate
  threshold) — https://developers.google.com/speed/public-dns/docs/isp and
  https://developers.google.com/speed/public-dns/docs/troubleshooting .
  No official Cloudflare/Quad9 per-client QPS found (§6).
- EndPositive benchmark claim: Slipstream achieves "a 10-fold time decrease
  in exfiltrating a 10 MB file, while using up to 15% less queries" vs the
  compared baseline, and "up to 37% less queries" for downloads; QUIC CC
  "accurately determines the query rate of the used DNS resolver" —
  https://endpositive.github.io/slipstream/ . Their README highlights
  "60% lower header overhead than DNSTT" and adaptive CC for rate-limited
  resolvers — http://github.com:443/EndPositive/slipstream
- Mygod loopback snapshot (10 MiB each direction, averaged 5 runs, local
  loopback — **not** through a real resolver): dnstt exfil 16.207 s /
  download 2.492 s; slipstream (C) 5.332 / 1.096 s; slipstream-rust
  3.249 / 0.978 s; slipstream-rust authoritative 1.602 / 0.407 s —
  https://github.com/Mygod/slipstream-rust
- Real-resolver expectation framing from EndPositive: classic DNS tunnels
  are "often limited, with throughput often not exceeding several hundred
  kilobytes per second", constrained by max message size, request-response
  model, and resolver rate-limiting —
  https://endpositive.github.io/slipstream/
- Third-party emulator numbers (Soar; 100 KB fetch, median of 3):
  slipstream-rust 91 KB/s realistic, 57 KB/s lossy (10% each way),
  63 KB/s rate-limited resolvers — https://github.xiaohuzi123231346.workers.dev/hiddify/soar
  (indicative only, competitor's emulator).
- Keep-alive tuning trade-off: shorter keep-alive = lower idle
  server→client latency, more idle queries against the resolver's rate
  limit; slipstream-rust default `-t 400` ms (§2) —
  https://endpositive.github.io/slipstream/protocol.html and
  https://github.com/Fox-Fig/slipstream-rust-plus-deploy . Anecdotal:
  one client raised keep-alive to 2 s and idle timeout to 180 s to trip
  resolver rate limits less —
  https://github.com/pavellizunov/vpnrouter/commit/27696a26b3f4340a5be12058ccacebe61b929591
- Domain length matters: shorter tunnel domain = more payload per query
  (§1) — https://github.com/gh4rib/dnstt ; Slipstream header overhead
  24 B vs DNSTT 59 B per packet —
  https://endpositive.github.io/slipstream/protocol.html
- Server-side conntrack is a real bottleneck at scale on UDP/53; use the
  upstream sysctl baseline in §2 —
  https://github.com/Mygod/slipstream-rust

## Unverified / could not confirm

- Official DNSTT page https://www.bamsoftware.com/software/dnstt/ returned
  HTTP 403 to the fetcher; DNSTT README facts above are from the pkg.go.dev
  man pages (official source tree) plus a GitHub mirror of the README
  (https://github.com/gh4rib/dnstt) and **[local]** prior research. Version
  v1.20260501.0 and CC0 license are **[local]**, not re-verified here.
- DNSTT `-mtu` default numeric value: man page only says `maxUDPPayload`;
  "1232" is **[local]**-verified + third-party deploy docs, not quoted from
  upstream text fetched here.
- Slipstream-server `--domain` repeatability (multiple domains per
  instance): no source found either way. Assume single-domain per instance
  until checked against the binary's `--help`.
- Slipstream-server `--fallback`, `--max-connections`,
  `--idle-timeout-seconds`, `--dns-listen-host` semantics and defaults:
  flag existence is **[local]**-verified only; public docs fetched here do
  not define them. Same for any client flags beyond those in §2 (e.g.
  SIP003 option names).
- AliRezaBeigy release **asset filename listing**: the releases page text
  lists platforms, not filenames. `slipstream-server-linux-arm64` is
  constructed by the deploy script's own naming code and
  `slipstream-client-linux-arm64` appears in the README client table
  (via a fork); neither was read off a GitHub release-asset list directly.
  Exact names for linux arm64-musl, macOS Intel, and darwin client assets
  are unverified. Whether every listed platform has both client and server
  assets (vs client-only for Windows/macOS) is also unverified from the
  page text.
- Cloudflare 1.1.1.1 and Quad9 per-client rate limits: no official numbers
  found; community/anecdotal claims in §6 must not be presented to users as
  guarantees. Whether 1.1.1.1/9.9.9.9 reliably pass large TXT tunnel traffic
  in any given country/ISP is untested here — panel should include a
  resolver test rather than promise specific resolvers work.
- Cloudflare EDNS 1232 figure is from a community post, not official docs.
- Whether dnstt-client's DoH stack supports HTTP/2 (matters for Quad9 DoH
  after its HTTP/1.1 shutdown): not verified.
- EndPositive (C) slipstream server/client CLI flags: docs site usage page
  was not retrievable (installation/protocol pages only); flags in §2 are
  the Rust implementation's, which is the ecosystem standard **[local]**.
  Do not assume C and Rust CLIs are identical.
- Performance numbers are upstream loopback/benchmark claims or a
  competitor's emulator; no real-resolver, real-VPS measurement was done
  for this report.
- systemd-resolved fix steps are from third-party guides built on the
  official man pages; Ubuntu-version-specific packaging differences (e.g.
  separate `systemd-resolved` package since Ubuntu 23.04) were noted by a
  third-party guide and not verified against Ubuntu's own docs here.
