package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// esc encodes a query value, keeping : and , readable (Nekoray examples use them raw; parsers decode either way).
func esc(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == ':' || c == ',' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func frag(s string) string { return url.QueryEscape(s) }

type LinkGroup struct {
	Title string   `json:"title"`
	Links []string `json:"links"`
}

type Outputs struct {
	Groups          []LinkGroup `json:"groups"`
	RawCommands     []string    `json:"rawCommands"`
	JSON            string      `json:"json"`
	Subscription    string      `json:"subscription"`
	SubscriptionB64 string      `json:"subscriptionB64"`
	DNSRecords      []DNSRecord `json:"dnsRecords"`
	Warnings        []string    `json:"warnings"`
}

type DNSRecord struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	TTL   string `json:"ttl"`
	Note  string `json:"note"`
}

func dnsRecords(cfg *Config) []DNSRecord {
	ip := cfg.PublicIP
	if ip == "" {
		ip = "<YOUR_SERVER_IP>"
	}
	return []DNSRecord{
		{"A", cfg.DnsttNSHost, ip, "300", "DNS only (grey cloud on Cloudflare) — never proxied"},
		{"NS", cfg.DnsttDomain, cfg.DnsttNSHost, "300", "Delegates the DNSTT tunnel zone to your server"},
		{"A", cfg.SlipNSHost, ip, "300", "DNS only (grey cloud on Cloudflare) — never proxied"},
		{"NS", cfg.SlipDomain, cfg.SlipNSHost, "300", "Delegates the Slipstream tunnel zone to your server"},
	}
}

func stripPort53(r string) string { return strings.TrimSuffix(r, ":53") }

func buildOutputs(cfg *Config, p Paths) *Outputs {
	out := &Outputs{DNSRecords: dnsRecords(cfg)}
	pub := dnsttPubkey(p)
	remark := cfg.Remark
	if remark == "" {
		remark = "DNS Tunnel"
	}
	socksQ := ""
	userinfo := ""
	if cfg.SocksAuth {
		socksQ = "&socksUsername=" + esc(cfg.SocksUser) + "&socksPassword=" + esc(cfg.SocksPass)
		userinfo = url.QueryEscape(cfg.SocksUser) + ":" + url.QueryEscape(cfg.SocksPass) + "@"
	} else {
		out.Warnings = append(out.Warnings, "SOCKS auth is OFF: anyone who knows your tunnel domain (and DNSTT pubkey) gets an open proxy through your server. Turn auth on unless you really mean this.")
	}
	var all []string

	// --- Nekoray mod ---
	var nek []string
	for _, r := range cfg.Resolvers {
		nek = append(nek, fmt.Sprintf("dnstt://%s?pubkey=%s&resolver=%s&type=udp&insecure=1%s#%s",
			cfg.DnsttDomain, pub, esc(r), socksQ, frag(remark+" DNSTT "+stripPort53(r))))
	}
	for _, r := range cfg.DoHResolvers {
		nek = append(nek, fmt.Sprintf("dnstt://%s?pubkey=%s&resolver=%s&type=doh&insecure=1%s#%s",
			cfg.DnsttDomain, pub, esc(r), socksQ, frag(remark+" DNSTT DoH")))
	}
	for _, r := range cfg.DoTResolvers {
		nek = append(nek, fmt.Sprintf("dnstt://%s?pubkey=%s&resolver=%s&type=dot&insecure=1%s#%s",
			cfg.DnsttDomain, pub, esc(r), socksQ, frag(remark+" DNSTT DoT "+r)))
	}
	if len(cfg.Resolvers) > 0 {
		nek = append(nek, fmt.Sprintf("slipstream://%s%s?resolver=%s&cc=%s&keepAlive=%d&insecure=1#%s",
			userinfo, cfg.SlipDomain, esc(strings.Join(cfg.Resolvers, ",")), cfg.Congestion, cfg.KeepAliveMs, frag(remark+" Slipstream")))
		for _, r := range cfg.Resolvers {
			nek = append(nek, fmt.Sprintf("slipstream://%s%s?resolver=%s&cc=%s&keepAlive=%d&insecure=1#%s",
				userinfo, cfg.SlipDomain, esc(r), cfg.Congestion, cfg.KeepAliveMs, frag(remark+" Slipstream "+stripPort53(r))))
		}
	}
	if cfg.PublicIP != "" {
		nek = append(nek, fmt.Sprintf("slipstream://%s%s?resolver=%s:53&authoritative=1&cc=%s&keepAlive=%d&insecure=1#%s",
			userinfo, cfg.SlipDomain, cfg.PublicIP, cfg.Congestion, cfg.KeepAliveMs, frag(remark+" Slipstream direct")))
		nek = append(nek, fmt.Sprintf("dnstt://%s?pubkey=%s&resolver=%s:53&type=udp&insecure=1%s#%s",
			cfg.DnsttDomain, pub, cfg.PublicIP, socksQ, frag(remark+" DNSTT direct")))
	}
	out.Groups = append(out.Groups, LinkGroup{"Nekoray (mod) — paste into Nekoray: Server → Add profile from clipboard", nek})
	all = append(all, nek...)

	// --- Slipstreamplus style ---
	var sp []string
	for _, r := range cfg.Resolvers {
		sp = append(sp, fmt.Sprintf("DNSTT://%s@%s:53?dns=%s#%s", pub, cfg.DnsttDomain, stripPort53(r), frag(remark+" DNSTT "+stripPort53(r))))
	}
	if len(cfg.Resolvers) > 0 {
		var ips []string
		for _, r := range cfg.Resolvers {
			ips = append(ips, stripPort53(r))
		}
		sp = append(sp, fmt.Sprintf("SLIPSTREAM://%s%s:53?dns=%s#%s", userinfo, cfg.SlipDomain, strings.Join(ips, ","), frag(remark+" Slipstream")))
	}
	out.Groups = append(out.Groups, LinkGroup{"Slipstreamplus style", sp})
	all = append(all, sp...)

	// --- dnst:// spec ---
	var ds []string
	_, slipDER := certFingerprint(p.slipCert())
	certParam := ""
	if slipDER != nil {
		certParam = "&cert=" + base64.RawURLEncoding.EncodeToString(slipDER)
	}
	for _, r := range cfg.Resolvers {
		ds = append(ds, fmt.Sprintf("dnst://%s/dnstt/socks?pubkey=%s&dns=%s%s#%s",
			cfg.DnsttDomain, pub, stripPort53(r), socksQ, frag(remark+" DNSTT "+stripPort53(r))))
	}
	if len(cfg.Resolvers) > 0 {
		ds = append(ds, fmt.Sprintf("dnst://%s/slipstream/socks?dns=%s%s%s#%s",
			cfg.SlipDomain, stripPort53(cfg.Resolvers[0]), certParam, socksQ, frag(remark+" Slipstream")))
	}
	out.Groups = append(out.Groups, LinkGroup{"dnst:// spec (dns=/socks params are non-standard additions; spec parsers ignore unknown params)", ds})
	all = append(all, ds...)

	// --- SSH profiles ---
	var sshRaw []string
	if cfg.SSHEnabled {
		for _, a := range cfg.SSHAccounts {
			if !a.Enabled {
				continue
			}
			g, rawLines, nekLink := sshAccountOutputs(cfg, p, a, remark)
			out.Groups = append(out.Groups, g)
			sshRaw = append(sshRaw, rawLines...)
			// Nekoray SSH link also goes into the Nekoray group + subscription
			out.Groups[0].Links = append(out.Groups[0].Links, nekLink)
			all = append(all, nekLink)
		}
		out.Groups = append(out.Groups, sshChainOutputs(cfg, p))
		if cfg.TunnelBackend == "ssh" {
			out.Warnings = append(out.Warnings, "Tunnel backend is SSH: DNSTT/Slipstream local ports speak SSH, not SOCKS5. Use the chain instructions in the SSH advanced group, or switch Tunnel backend back to socks in Setup.")
		}
	}

	// --- Raw official client commands ---
	raw := []string{
		"# DNSTT official client — local port 7000 then speaks SOCKS5 (server forwards to SOCKS5):",
	}
	for _, r := range cfg.Resolvers {
		raw = append(raw, fmt.Sprintf("dnstt-client -udp %s -pubkey %s %s 127.0.0.1:7000", r, pub, cfg.DnsttDomain))
	}
	for _, r := range cfg.DoHResolvers {
		raw = append(raw, fmt.Sprintf("dnstt-client -doh %s -pubkey %s %s 127.0.0.1:7000", r, pub, cfg.DnsttDomain))
	}
	for _, r := range cfg.DoTResolvers {
		raw = append(raw, fmt.Sprintf("dnstt-client -dot %s -pubkey %s %s 127.0.0.1:7000", r, pub, cfg.DnsttDomain))
	}
	raw = append(raw, "# Slipstream official client — local port 7001 then speaks SOCKS5:")
	for _, r := range cfg.Resolvers {
		raw = append(raw, fmt.Sprintf("slipstream-client --domain %s --resolver %s --tcp-listen-host 127.0.0.1 --tcp-listen-port 7001 -c %s -t %d",
			cfg.SlipDomain, r, cfg.Congestion, cfg.KeepAliveMs))
	}
	if len(cfg.Resolvers) > 1 {
		var parts []string
		for _, r := range cfg.Resolvers {
			parts = append(parts, "--resolver "+r)
		}
		raw = append(raw, fmt.Sprintf("slipstream-client --domain %s %s --tcp-listen-host 127.0.0.1 --tcp-listen-port 7001 -c %s -t %d",
			cfg.SlipDomain, strings.Join(parts, " "), cfg.Congestion, cfg.KeepAliveMs))
	}
	if cfg.PublicIP != "" {
		raw = append(raw, fmt.Sprintf("slipstream-client --domain %s --authoritative %s:53 --tcp-listen-host 127.0.0.1 --tcp-listen-port 7001 -c %s -t %d",
			cfg.SlipDomain, cfg.PublicIP, cfg.Congestion, cfg.KeepAliveMs))
	}
	if cfg.SocksAuth {
		raw = append(raw, fmt.Sprintf("# SOCKS5 auth for the local port: username=%s password=%s", cfg.SocksUser, cfg.SocksPass))
	}
	out.RawCommands = append(raw, sshRaw...)

	// --- JSON + subscription ---
	fp, _ := certFingerprint(p.slipCert())
	j := map[string]any{
		"dnstt": map[string]any{"domain": cfg.DnsttDomain, "pubkey": pub, "resolvers": cfg.Resolvers,
			"dohResolvers": cfg.DoHResolvers, "dotResolvers": cfg.DoTResolvers, "mtu": cfg.MTU},
		"slipstream": map[string]any{"domain": cfg.SlipDomain, "resolvers": cfg.Resolvers,
			"congestionControl": cfg.Congestion, "keepAliveMs": cfg.KeepAliveMs, "certSha256": fp},
		"socks":    map[string]any{"auth": cfg.SocksAuth, "username": cfg.SocksUser, "password": cfg.SocksPass},
		"serverIp": cfg.PublicIP, "remark": remark, "ssh": sshJSON(cfg, p),
		"tunnelBackend": cfg.TunnelBackend,
	}
	jb, _ := json.MarshalIndent(j, "", "  ")
	out.JSON = string(jb)
	out.Subscription = strings.Join(all, "\n") + "\n"
	out.SubscriptionB64 = base64.StdEncoding.EncodeToString([]byte(out.Subscription))
	return out
}

func (o *Outputs) format(name string) string {
	var b strings.Builder
	switch name {
	case "nekray", "nekoray":
		for _, l := range o.Groups[0].Links {
			b.WriteString(l + "\n")
		}
	case "slipstreamplus":
		for _, l := range o.Groups[1].Links {
			b.WriteString(l + "\n")
		}
	case "dnst":
		for _, l := range o.Groups[2].Links {
			b.WriteString(l + "\n")
		}
	case "ssh":
		for _, g := range o.Groups[3:] {
			b.WriteString("\n== " + g.Title + " ==\n")
			for _, l := range g.Links {
				b.WriteString(l + "\n")
			}
		}
	case "raw":
		b.WriteString(strings.Join(o.RawCommands, "\n") + "\n")
	case "json":
		b.WriteString(o.JSON + "\n")
	case "sub":
		b.WriteString(o.Subscription)
	case "sub64":
		b.WriteString(o.SubscriptionB64 + "\n")
	default: // all
		for _, g := range o.Groups {
			b.WriteString("\n== " + g.Title + " ==\n")
			for _, l := range g.Links {
				b.WriteString(l + "\n")
			}
		}
		b.WriteString("\n== Raw official client commands ==\n" + strings.Join(o.RawCommands, "\n") + "\n")
		b.WriteString("\n== JSON ==\n" + o.JSON + "\n")
		b.WriteString("\n== Subscription (all links) ==\n" + o.Subscription)
		b.WriteString("\n== Subscription base64 ==\n" + o.SubscriptionB64 + "\n")
		for _, w := range o.Warnings {
			b.WriteString("\nWARNING: " + w + "\n")
		}
	}
	return b.String()
}
