# dnspanel — DNSTT + Slipstream server panel

One program for your VPS that runs **both** DNS tunnels together on the same
IP and the same UDP port 53, with a WebUI and a CLI. It gives you ready
copy-paste links for Nekoray (mod), Slipstreamplus-style apps, `dnst://`
apps, and the official clients — plus a built-in test that proves whether
each tunnel actually works.

DNS tunnels are the emergency option for networks where almost everything is
blocked but DNS still resolves. They are slow compared to VLESS/Hysteria2/
WireGuard — use those when they work, keep this for when they don't.

## Download

Ready-to-install bundles (panel + both tunnel cores + installer) are on the
[Releases page](https://github.com/SomeBytee/dnspanel/releases). Current
release **1.0.0**, direct downloads:

- [dnspanel-1.0.0-linux-amd64.tar.gz](https://github.com/SomeBytee/dnspanel/releases/download/v1.0.0/dnspanel-1.0.0-linux-amd64.tar.gz)
- [dnspanel-1.0.0-linux-arm64.tar.gz](https://github.com/SomeBytee/dnspanel/releases/download/v1.0.0/dnspanel-1.0.0-linux-arm64.tar.gz)
- [dnspanel-1.0.0-source.zip](https://github.com/SomeBytee/dnspanel/releases/download/v1.0.0/dnspanel-1.0.0-source.zip)
- [SHA256SUMS.txt](https://github.com/SomeBytee/dnspanel/releases/download/v1.0.0/SHA256SUMS.txt)

Verify the SHA-256 after downloading, then see "Install (copy-paste)" below.

Release 1.0.0 checksums:

```
dfb1b27fe539d400585bc64ac57a504dcb20a70f14467b40e2d46b7ef7b6a6da  dnspanel-1.0.0-linux-amd64.tar.gz
128dc517db94dacef4b0318f185cb1667b06434fdebc28c29a9451e65e768071  dnspanel-1.0.0-linux-arm64.tar.gz
78f320c4d333486b14ce2a6c581fc2dc7307dedfcf74674d408abc6ec206ed78  dnspanel-1.0.0-source.zip
```

## How it works

```
client app (Nekoray etc.)
   │  DNS queries for *.t.example.com  (DNSTT)
   │  DNS queries for *.s.example.com  (Slipstream)
   ▼
public resolver (8.8.8.8 / 1.1.1.1 / DoH / DoT …)
   │  forwards to your server because you delegated those subdomains (NS)
   ▼
your VPS, UDP 53 ── dnspanel DNS demultiplexer
   ├─ *.t.example.com ─► dnstt-server      (127.0.0.1:5301)
   └─ *.s.example.com ─► slipstream-server (127.0.0.1:5302)
                              │ both forward TCP to
                              ▼
                    built-in SOCKS5 (127.0.0.1:18080, auth on)
                              ▼
                           internet
```

Key points:

- **Both tunnels share UDP/53.** The demux reads the query name and routes
  by domain suffix. Unknown domains get REFUSED (configurable to drop).
- Neither DNSTT nor Slipstream is a proxy by itself: each is a plain TCP
  forward to one fixed target. dnspanel's built-in SOCKS5 is that target, so
  the client's local port speaks SOCKS5. **TCP only — no UDP** through
  either tunnel (that's inherent to both protocols).
- **SOCKS auth is on by default** with generated credentials, included in
  your links. Without auth, anyone who knows your tunnel domain (and DNSTT
  pubkey) gets an open proxy through your VPS. Don't turn it off unless you
  really mean it.
- DNSTT is authenticated by its Noise public key (in the link). Slipstream
  uses TLS 1.3 inside QUIC; links carry `insecure=1` (no cert pinning) and
  the `dnst://`/JSON output includes the cert for pinning if you want it.

## Requirements

- Linux VPS with systemd (Ubuntu/Debian), amd64 or arm64, root/sudo.
- **A separate cheap domain** for tunnels. Do not use your main website
  domain — tunnel subdomains get delegated to your server and generate lots
  of DNS traffic. Any registrar + DNS provider works (Cloudflare DNS is fine).
- Inbound **UDP 53** reachable from the internet (VPS firewall + provider
  security group), and TCP 18443 for the panel (changeable).
- Nothing else: cores are bundled, no Dante/Python/Node needed.

## Install (copy-paste)

Download the bundle for your arch, then:

```bash
tar xzf dnspanel-1.0.0-linux-amd64.tar.gz
cd dnspanel-1.0.0-linux-amd64
sudo ./install.sh example.com 203.0.113.7
```

Replace `example.com` with your tunnel domain and `203.0.113.7` with your
VPS public IP. (Both optional: `./install.sh` alone, then fill Setup in the
panel.) The installer prints, **once**, the generated panel password, the
panel URL, the cert fingerprint, and the DNS records to create.

Then:

1. Open `https://YOUR_IP:18443` and log in. The HTTPS cert is self-signed,
   so the browser warning is expected — check the SHA-256 fingerprint
   matches what the installer printed (also `dnspanel status`).
2. Create the DNS records (next section).
3. Panel → **Test** page → Run test (+ public resolver). Or SSH:
   `dnspanel test --public`
4. Panel → **Output / Links** → copy the Nekoray links into Nekoray
   (Server → Add profile from clipboard), or `dnspanel output` over SSH.

Updating: extract the new bundle and re-run `sudo ./install.sh` — config,
keys, credentials and password are preserved.

Uninstall: `sudo dnspanel uninstall` (keeps config/keys) or
`sudo dnspanel uninstall --purge` (deletes everything).

## DNS records

For base domain `example.com` and server IP `203.0.113.7` (the panel's
DNS Records page and `dnspanel dns-records` show yours exactly):

| Type | Name | Value | TTL |
|---|---|---|---|
| A | `tns.example.com` | `203.0.113.7` | 300 |
| NS | `t.example.com` | `tns.example.com` | 300 |
| A | `sns.example.com` | `203.0.113.7` | 300 |
| NS | `s.example.com` | `sns.example.com` | 300 |

- On **Cloudflare**, the two A records must be **DNS only (grey cloud)**,
  never proxied (orange cloud breaks delegation and hides your real IP).
- The NS hostnames (`tns`/`sns`) must not be under the delegated zones
  (`t`/`s`) — the defaults already satisfy this.
- Propagation usually takes minutes with TTL 300. The Test page checks NS
  and A records through public resolvers and tells you what it sees.

## WebUI tour

- **Dashboard** — service states (dnstt / slipstream / demux / socks /
  panel), uptime, restarts, last error, demux query counters, SOCKS
  counters, start/stop/restart buttons, panel cert fingerprint.
- **Setup** — base domain (derives `t.`/`s.`/`tns.`/`sns.`), explicit
  domains if you want different names, public IP, resolvers (UDP list, DoH
  list, DoT list), MTU, congestion control (bbr/dcubic), keep-alive, SOCKS
  auth + credentials, ports, panel bind/TLS. Save restarts tunnel services.
  Also: regenerate DNSTT keypair / Slipstream cert / SOCKS credentials
  (old links stop working), change panel password.
- **DNS Records** — exact table with copy buttons.
- **Output / Links** — every format below with copy buttons + subscription
  download.
- **Test** — doctor + end-to-end (see below).
- **Logs** — per-service logs (also files in `/var/log/dnspanel/`).

Panel security: password login (PBKDF2-HMAC-SHA256, 210k iterations),
session cookie HttpOnly + SameSite, CSRF token on every change, login
rate-limit (10 failures / 5 min / IP), HTTPS with self-signed cert by
default. Plain HTTP is refused on a public bind unless you explicitly enable
"allow insecure panel" in Setup. Keep port 18443 firewalled to your IP if
your provider allows it.

## Output formats

`dnspanel output [--format all|nekoray|slipstreamplus|dnst|raw|json|sub|sub64]`
and the Output page produce:

- **Nekoray (mod)** — per UDP resolver, DoH and DoT variants for DNSTT;
  combined + per-resolver + direct/authoritative for Slipstream. SOCKS
  credentials included, `insecure=1` by default:
  ```
  dnstt://t.example.com?pubkey=<64hex>&resolver=8.8.8.8:53&type=udp&insecure=1&socksUsername=…&socksPassword=…#Name
  slipstream://user:pass@s.example.com?resolver=8.8.8.8:53,1.1.1.1:53&cc=bbr&keepAlive=400&insecure=1#Name
  ```
- **Slipstreamplus style** — `DNSTT://<pubkey>@t.example.com:53?dns=8.8.8.8#Name`,
  `SLIPSTREAM://user:pass@s.example.com:53?dns=8.8.8.8,1.1.1.1#Name`
- **dnst:// spec** — `dnst://t.example.com/dnstt/socks?pubkey=…&dns=8.8.8.8#Name`,
  `dnst://s.example.com/slipstream/socks?dns=…&cert=<base64url-DER>#Name`
  (`dns=`/SOCKS params are non-standard additions; spec parsers must ignore
  unknown params).
- **Raw official client commands** — `dnstt-client -udp …` /
  `slipstream-client --domain … --resolver …`; the local port then speaks
  SOCKS5 with the shown credentials.
- **JSON** config block, **subscription** text (all links) and its base64.

Which resolver should you use? The one that works from the client's network.
8.8.8.8/1.1.1.1 are defaults; some networks only allow their own resolver —
add it in Setup (UDP list) and new links are generated. DoH/DoT variants
(DNSTT) hide the tunnel queries from the local network. The "direct" links
talk straight to your server IP, bypassing recursive resolvers — fastest,
but only works if UDP/53 to your IP isn't blocked and doesn't look like
normal DNS to a filter.

## Test / doctor

Panel Test page or `dnspanel test [--public] [--json]` checks:

- bundled binaries present/executable, config validity, SOCKS auth warning,
  systemd-resolved stub detection, port availability, public IP match;
- **delegation**: NS records for both tunnel domains and A records for the
  NS hostnames, queried through 8.8.8.8 and 1.1.1.1;
- **end-to-end**: spawns the bundled client for each protocol, connects
  through the demux → tunnel → SOCKS to a local echo server, verifies the
  reply, reports latency. `--public` repeats it through your first
  configured public resolver, like a real client.

Tests have timeouts and clean up their client processes.

## CLI reference

```
dnspanel init [--domain example.com] [--ip 203.0.113.7] [--password …]
              [--panel-port 18443] [--non-interactive] [--force]
dnspanel serve                     # foreground (systemd runs this)
dnspanel install | uninstall [--purge]
dnspanel start|stop|restart        # whole systemd service
dnspanel start|stop|restart dnstt|slipstream|demux|socks
dnspanel status [--json]
dnspanel output [--format …]
dnspanel dns-records
dnspanel test [--public] [--json]  # alias: doctor
dnspanel logs [dnstt|slipstream|demux|socks|panel] [-n 100]
dnspanel passwd [--password …]
dnspanel config show|path|set <key> <value>
dnspanel version
```

Files: program `/opt/dnspanel/`, config `/etc/dnspanel/config.json` (0600),
keys/certs `/var/lib/dnspanel/`, logs `/var/log/dnspanel/`. The service runs
as the unprivileged `dnspanel` user with only `CAP_NET_BIND_SERVICE` (for
UDP/53). Common flags `--config/--data-dir/--bin-dir/--log-dir` allow a
manual layout, e.g. `./dnspanel init && ./dnspanel serve` in a folder.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Test: "no NS record seen" | Records not created yet or not propagated. Recheck the table, wait, re-run. On Cloudflare make sure you created NS records (not CNAME) and A records are grey-cloud. |
| Test: A record points to a different IP | Orange-cloud (proxied) A record, or wrong public IP in Setup. Set DNS only; set Setup public IP to the IP that receives UDP/53. |
| Demux fails to bind :53, "address already in use" | systemd-resolved stub or another DNS server. See below. |
| Delegation OK, end-to-end local OK, public test fails | Resolver rate-limits/blocks TXT or long queries, or UDP/53 to your server is filtered by the provider. Try another resolver in Setup, DoH/DoT DNSTT links, or check provider firewall for inbound UDP 53. |
| Client connects but no traffic | Wrong SOCKS credentials in the client, or old links after regenerating keys/credentials. Re-copy from Output. |
| Very slow / stalls | Normal for DNS tunnels to a degree. Try Slipstream (usually faster), bbr vs dcubic, a closer/less-loaded resolver, lower MTU if responses get truncated (Setup, default 1232). |
| Panel unreachable | `systemctl status dnspanel`, `dnspanel logs panel`, check TCP 18443 in firewall/security group. |
| Browser cert warning | Expected (self-signed). Verify fingerprint vs installer/`dnspanel status`, then proceed. |
| Forgot panel password | SSH in: `sudo dnspanel passwd`, then `sudo dnspanel restart`. |

### Port 53 conflict (systemd-resolved)

If logs show the demux cannot bind UDP 53 because systemd-resolved's stub
listener holds it, disable the stub (the VPS keeps resolving via the real
upstream servers):

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/dnspanel.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
sudo dnspanel restart
```

Verify the VPS still resolves: `getent hosts example.com`.

## Security notes

- Treat links like passwords: they contain SOCKS credentials and the DNSTT
  pubkey. Anyone with a link can use your tunnel.
- Keep SOCKS auth on. The SOCKS port itself only listens on 127.0.0.1.
- Regenerate keys/credentials in Setup if a link leaks; old links die.
- The panel is an admin surface: strong password, firewall 18443 if you can.
- Bundled core provenance/hashes/licenses: `PROVENANCE.md`. Research and
  sources: `RESEARCH.md`.

## Honest testing status

Verified by us before delivery: unit tests (demux routing incl. concurrency,
SOCKS5 auth/connect/UDP-associate refusal, link formats, config validation,
password hashing), WebUI login/CSRF/output smoke test, installer script
logic, and Slipstream end-to-end through the demux on loopback. Our build
sandbox blocks `sendto()` syscalls, which prevented a full DNSTT
end-to-end run there (the Go core uses raw syscalls); DNSTT routing through
the demux is unit-tested with fake backends, and the same DNSTT core is the
one already shipped/tested in the Nekoray mod. Not tested by us: your real
VPS, real DNS delegation/propagation, public-resolver path from your
network, arm64 hardware. The Test page checks exactly those on your server.

## Releases (GitHub Actions)

Pushing a version tag builds the linux amd64 + arm64 bundles and publishes
them as a GitHub Release with `SHA256SUMS.txt`:

```bash
git tag v1.0.1
git push origin v1.0.1
```

The workflow (`.github/workflows/release.yml`) runs `go vet` + `go test`,
builds DNSTT from the pinned official source, downloads the pinned
Slipstream cores with SHA-256 verification (see `PROVENANCE.md`), packages
with `package.sh`, and uploads the tarballs + source zip. A manual run from
the Actions tab builds the same bundles as workflow artifacts without
creating a release. To build locally instead: `bash package.sh` (see the
environment overrides documented at the top of that script).
