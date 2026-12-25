# dnspanel — DNSTT + Slipstream + SSH server panel

One program for your VPS that runs **both** DNS tunnels together on the same
IP and the same UDP port 53, plus a built-in forwarding-only **SSH tunnel
server**, with a WebUI and a CLI. It gives you ready copy-paste links for
Nekoray (mod), Slipstreamplus-style apps, `dnst://` apps, SSH clients
(OpenSSH/Bitvise/PuTTY) and the official clients — plus a built-in test
that proves whether each tunnel actually works. It is built to run
**alongside a v2ray panel** (3x-ui/xray) and anything else on the same VPS
without conflicting (see "Coexistence"), and it can **update itself** from
GitHub Releases with one click in the panel (see "Updating").

DNS tunnels are the emergency option for networks where almost everything is
blocked but DNS still resolves. They are slow compared to VLESS/Hysteria2/
WireGuard — use those when they work, keep this for when they don't.

## Download

Ready-to-install bundles (panel + both tunnel cores + installer) are on the
[Releases page](https://github.com/SomeBytee/dnspanel/releases). Current
release **1.1.0**, direct downloads:

- [dnspanel-1.1.0-linux-amd64.tar.gz](https://github.com/SomeBytee/dnspanel/releases/download/v1.1.0/dnspanel-1.1.0-linux-amd64.tar.gz)
- [dnspanel-1.1.0-linux-arm64.tar.gz](https://github.com/SomeBytee/dnspanel/releases/download/v1.1.0/dnspanel-1.1.0-linux-arm64.tar.gz)
- [dnspanel-1.1.0-source.zip](https://github.com/SomeBytee/dnspanel/releases/download/v1.1.0/dnspanel-1.1.0-source.zip)
- [SHA256SUMS.txt](https://github.com/SomeBytee/dnspanel/releases/download/v1.1.0/SHA256SUMS.txt)

Verify the SHA-256 after downloading, then see "Install (copy-paste)" below.

Release 1.1.0 checksums:

```
87064c3f13cc23d40ee5dcdc265ee637eb31a646b49521011b1a207c4bb9b2fe  dnspanel-1.1.0-linux-amd64.tar.gz
329793659334d8c31373ed5269525dbd38caf3f9d2998fc30831110ebda76d46  dnspanel-1.1.0-linux-arm64.tar.gz
9ed7c10e926d47aa9a3e90a11d85f786eb71ff46b1952bcd36e1b071116af1d0  dnspanel-1.1.0-source.zip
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
  security group), TCP 18443 for the panel and TCP 2222 for SSH (both
  changeable, auto-picked free if taken — see "Coexistence").
- Nothing else: cores are bundled, no Dante/Python/Node needed.

## Install (copy-paste)

**One-go installer** — downloads the latest release, verifies SHA-256,
installs everything (coexistence-safe next to a v2ray panel). Replace
`example.com` with your separate tunnel domain and `203.0.113.7` with your
VPS public IP:

```bash
curl -fsSL https://raw.githubusercontent.com/SomeBytee/dnspanel/main/get.sh | sudo bash -s -- example.com 203.0.113.7
```

No args also works — it prompts for the domain and auto-detects the IP:
`curl -fsSL https://raw.githubusercontent.com/SomeBytee/dnspanel/main/get.sh | sudo bash`.
Pin a version with `--version v1.1.0`, non-interactive with `--yes`
(env `DNSPANEL_DOMAIN`/`DNSPANEL_IP`). **Upgrade = same one-liner again**
(config/keys/accounts preserved). Cautious variant: download first, inspect,
then run — `curl -fsSLO https://raw.githubusercontent.com/SomeBytee/dnspanel/main/get.sh && less get.sh && sudo bash get.sh example.com 203.0.113.7`.
`get.sh` is also a release asset:
`https://github.com/SomeBytee/dnspanel/releases/latest/download/get.sh`.

Manual method: download the bundle for your arch, then:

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

Updating: from 1.1.0 onward, one click in the panel or `sudo dnspanel
update` (see "Updating"). Upgrading a 1.0.0 install to 1.1.0: re-run the
one-go installer above once (or extract the new bundle and re-run
`sudo ./install.sh`) — config, keys, credentials and password are
preserved, SSH accounts are generated and printed, and the self-update
helper is installed.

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
  ssh / panel), update banner when a new release exists, uptime, restarts, last error, demux query counters, SOCKS
  counters, start/stop/restart buttons, panel cert fingerprint.
- **Setup** — base domain (derives `t.`/`s.`/`tns.`/`sns.`), explicit
  domains if you want different names, public IP, resolvers (UDP list, DoH
  list, DoT list), MTU, congestion control (bbr/dcubic), keep-alive, SOCKS
  auth + credentials, ports, panel bind/TLS. Save restarts tunnel services.
  Also: regenerate DNSTT keypair / Slipstream cert / SOCKS credentials
  (old links stop working), change panel password.
- **SSH** — accounts (simple password / advanced key), add/remove/enable/
  disable/regenerate, expiry + session limits, private-key download, host
  key fingerprint + known_hosts line, all SSH client configs with copy
  buttons.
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
- **SSH** — per account (also `--format ssh`): Nekoray `ssh://` links
  (simple: password + host-key pin; advanced: embedded private key, plus a
  key-file variant), OpenSSH `ssh -D 1080` commands, `~/.ssh/config`
  blocks (advanced with keepalive/multiplexing), Bitvise + PuTTY settings,
  host-key fingerprint + known_hosts line, and chain/443 guidance.
  Subscription includes the Nekoray SSH links.
- **JSON** config block (incl. `ssh` section), **subscription** text (all
  links) and its base64.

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
dnspanel start|stop|restart dnstt|slipstream|demux|socks|ssh
dnspanel status [--json]
dnspanel output [--format …]
dnspanel dns-records
dnspanel test [--public] [--json]  # alias: doctor
dnspanel logs [dnstt|slipstream|demux|socks|ssh|panel] [-n 100]
dnspanel passwd [--password …]
dnspanel config show|path|set <key> <value>
dnspanel ssh list|add-simple [user]|add-advanced [user]|remove <user>
             enable|disable <user>|regen <user>|output|hostkey
dnspanel update [--check] [--force]   # self-update from GitHub Releases
dnspanel ports                        # public ports for your firewall
dnspanel version
```

Files: program `/opt/dnspanel/`, config `/etc/dnspanel/config.json` (0600),
keys/certs `/var/lib/dnspanel/`, logs `/var/log/dnspanel/`. The service runs
as the unprivileged `dnspanel` user with only `CAP_NET_BIND_SERVICE` (for
UDP/53). Common flags `--config/--data-dir/--bin-dir/--log-dir` allow a
manual layout, e.g. `./dnspanel init && ./dnspanel serve` in a folder.


## SSH tunnels (simple + advanced)

dnspanel includes its own **forwarding-only SSH server**. It does not touch
system sshd, `/etc/ssh` or system users, and it gives **no shell** — only
`direct-tcpip` forwarding (what `ssh -D`, Bitvise dynamic forwarding and
Nekoray's SSH profile use). Shell/exec/pty/agent/X11/subsystem requests are
rejected. **TCP only** (SSH cannot carry UDP). Default listen `0.0.0.0:2222`
(auto-picked free if taken; presets in Setup: 2222, 443 if free, 22 only if
free, or custom).

Two account kinds are generated on first install/upgrade:

- **Simple** — username + strong generated password. Easiest: paste the
  Nekoray `ssh://` link, or `ssh -D 1080 -N -p 2222 user@YOUR_IP` and use
  SOCKS5 `127.0.0.1:1080`. Bitvise/PuTTY settings are in the SSH page.
- **Advanced** — ed25519 keypair generated by the panel, password auth
  disabled for this account. Nekoray link with embedded key, key-file
  download (`.pem`), advanced `~/.ssh/config` with keepalive
  (`ServerAliveInterval 30`), `ExitOnForwardFailure`, multiplexing
  (`ControlMaster`, Linux/macOS), local-forward examples, Bitvise/PuTTY
  key-auth settings.

Manage accounts in the panel **SSH** page or `dnspanel ssh …`: multiple
accounts, enable/disable, optional expiry date, per-account max sessions,
regenerate password/key. Host key is ed25519, generated and persisted; its
SHA256 fingerprint and exact `known_hosts` line are in every output group —
links pin it (`hostKey=SHA256:…&insecure=0`). Regenerating the host key
(Setup) invalidates old pins.

Protections: per-account + global session limits, per-connection channel
limit, 30-minute idle timeout, keepalive answers, auth rate-limit with
temporary per-IP ban after repeated failures, connection logging (user,
source IP, target; never passwords/keys). Remote forwarding (`-R`) is off
by default; the advanced toggle enables it bound to loopback only.

Advanced modifications (SSH page / `dnspanel ssh output`):

- **SSH inside DNS tunnel**: Setup → Tunnel backend = `ssh` makes
  DNSTT/Slipstream forward to the SSH server instead of SOCKS, so the
  DNS-tunnel client's local port speaks SSH; then SSH through it (plain
  `ssh -p 7000 user@127.0.0.1`, ProxyCommand, or a Nekoray chain with the
  SSH profile after the DNSTT/Slipstream profile).
- **Port 443**: if TCP 443 is free (no v2ray/nginx on it), set SSH listen
  to `0.0.0.0:443` — SSH then passes port-based filters that allow HTTPS.
  If 443 is taken, dnspanel auto-picks another port instead of fighting.
- **Keepalive/anti-idle**: settings above are baked into the generated
  configs.

## Coexistence (v2ray panel / 3x-ui / anything else)

Yes — dnspanel is designed to run on the same VPS as a v2ray panel and
other services. It **never kills, stops or reconfigures other programs**:
no xray/3x-ui/nginx/sshd config edits, no iptables/nft changes, no
systemd-resolved edits, ufw rules are additive-only and only if ufw is
already active. Its own unit/user/dirs are unique, and the systemd unit
has resource limits (`MemoryMax=512M`, `CPUQuota=200%`, `TasksMax=1024`,
`Nice=5`) so it cannot starve your panel.

Ports it uses (defaults; `dnspanel ports` prints your actual public ones):

| Port | Proto | What | If taken |
|---|---|---|---|
| 53 | UDP | DNS demux (public IP) | **Cannot move** — delegation points here. Bind a different public IP or move the other DNS service yourself; doctor names the occupant |
| 18443 | TCP | WebUI panel (HTTPS) | Auto-picks a free port, persists + prints it |
| 2222 | TCP | SSH tunnel server | Auto-picks a free port, persists + prints it |
| 18080 | TCP | SOCKS5 backend, **127.0.0.1 only** | Auto-picks free loopback port |
| 5301 / 5302 | UDP | DNSTT / Slipstream backends, **127.0.0.1 only** | Auto-picks free loopback ports |

How conflicts are avoided:

- The demux binds your **public IP specifically** (`<publicIP>:53`) when
  known, not wildcard — so it coexists with the systemd-resolved stub on
  `127.0.0.53`, loopback/private DNS, and xray DNS inbounds on other
  addresses. Only another service on the *same* IP:53/UDP truly conflicts.
- Panel/SSH/SOCKS/backend ports are checked at install/init/start; if
  taken (e.g. by a 3x-ui panel or xray inbound), dnspanel moves **itself**
  to a free port and tells you. The other program is untouched.
- The doctor (`dnspanel test`) prints a coexistence report: every dnspanel
  port + occupant if any, and common v2ray-panel ports in use
  (informational only).
- Typical 3x-ui ports (panel, subscription, 80/443/2053/8443/2096
  inbounds) don't collide with dnspanel defaults at all. The one real
  clash to check: an xray inbound or DNS service already on UDP/53 of the
  same public IP.

## Updating (self-update from GitHub)

- **Panel**: when a new release exists, the Dashboard shows a banner
  (current → new version, release-notes link). Click **Update now**,
  confirm, and watch progress; the panel restarts and the page reconnects
  and shows the result.
- **CLI**: `sudo dnspanel update` (or `dnspanel update --check` to only
  check). Non-root CLI goes through the same helper as the panel.
- **Settings** (Setup): auto-check on/off (default on, every 6h, ETag
  cached, rate-limit friendly), auto-install on/off (**default off** —
  notify + one-click), channel stable/prerelease.
- **Safety**: downloads the correct amd64/arm64 bundle from the GitHub
  Release, verifies SHA-256 against the release `SHA256SUMS.txt` before
  installing (mismatch = abort, current version untouched), backs up the
  current binary + cores (last 2 kept), swaps atomically, restarts,
  health-checks, and **rolls back automatically** if the health check
  fails. Config, keys, certs and SSH accounts live outside the program
  dir and are always preserved. Downgrades are refused unless `--force`.
  Concurrent updates are locked out.
- **Trust model**: the panel runs unprivileged and can only write a tiny
  `{"action":"update"}` request file. A root-owned systemd oneshot
  (`dnspanel-update.service` + `.path`, installed by `install.sh`) derives
  the version and URLs itself from the GitHub API and verifies checksums —
  no URL or command ever comes from the panel, so a compromised panel
  cannot turn this into arbitrary root code execution beyond "install the
  latest verified dnspanel release". 1.0.0 installs get this mechanism by
  re-running the 1.1.0 installer once; from 1.1.0 onward it's one-click.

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
| SSH login rejected | Check account enabled/not expired in SSH page, correct port (may have auto-picked — see Dashboard/`dnspanel ssh list`), host-key pin matches (`dnspanel ssh hostkey`). Repeated failures ban your IP for 10 minutes. |
| Panel/SSH port changed after install | It was taken by another program; dnspanel auto-picked a free one and printed it. `dnspanel ports` / Dashboard show actual ports. |
| Update banner never appears | Auto-check off, offline, or GitHub rate limit. `dnspanel update --check` shows the exact state. |
| Forgot panel password | SSH in: `sudo dnspanel passwd`, then `sudo dnspanel restart`. |

### Port 53 conflict (systemd-resolved)

First choice: dnspanel already binds your public IP specifically, which
coexists with the stub. Only if the demux still cannot bind UDP 53 (e.g.
wildcard bind with no public IP set, or another DNS service on the same
IP), and logs/doctor name systemd-resolved, disable the stub (the VPS keeps resolving via the real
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
- SSH simple-account passwords and advanced private keys are stored in the
  0600 config (like SOCKS credentials) so the panel can render copy-paste
  configs; treat config backups and SSH links like passwords. Prefer the
  advanced key account for daily use; disable/delete accounts you don't use.
- Self-update trust model: see "Updating" — root helper only ever installs
  the latest checksum-verified GitHub release.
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

Pushing a version tag — or a commit to `main` that changes `version.txt` —
builds the linux amd64 + arm64 bundles and publishes them as a GitHub
Release with `SHA256SUMS.txt`:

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
