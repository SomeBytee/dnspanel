package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const version = "1.1.0"

type Config struct {
	BaseDomain            string   `json:"baseDomain"`
	DnsttDomain           string   `json:"dnsttDomain"`
	SlipDomain            string   `json:"slipDomain"`
	DnsttNSHost           string   `json:"dnsttNsHost"`
	SlipNSHost            string   `json:"slipNsHost"`
	PublicIP              string   `json:"publicIp"`
	DNSListen             string   `json:"dnsListen"` // demux, e.g. 0.0.0.0:53
	DnsttBackend          string   `json:"dnsttBackend"`
	SlipBackend           string   `json:"slipBackend"`
	SocksListen           string   `json:"socksListen"`
	SocksAuth             bool     `json:"socksAuth"`
	SocksUser             string   `json:"socksUser"`
	SocksPass             string   `json:"socksPass"`
	AllowNonLoopbackSocks bool     `json:"allowNonLoopbackSocks"`
	Resolvers             []string `json:"resolvers"` // host:port UDP resolvers
	DoHResolvers          []string `json:"dohResolvers"`
	DoTResolvers          []string `json:"dotResolvers"`
	MTU                   int      `json:"mtu"`
	Congestion            string   `json:"congestion"` // bbr|dcubic
	KeepAliveMs           int      `json:"keepAliveMs"`
	UnknownSuffix         string   `json:"unknownSuffix"` // refused|drop
	PanelListen           string   `json:"panelListen"`
	PanelTLS              bool     `json:"panelTls"`
	AllowInsecurePanel    bool     `json:"allowInsecurePanel"`
	PanelPassHash         string   `json:"panelPassHash"`
	Remark                string   `json:"remark"`
	EnableDnstt           bool     `json:"enableDnstt"`
	EnableSlip            bool     `json:"enableSlip"`
	// --- SSH tunnel server (v1.1.0) ---
	SSHEnabled            bool         `json:"sshEnabled"`
	SSHListen             string       `json:"sshListen"`
	SSHAllowRemoteForward bool         `json:"sshAllowRemoteForward"`
	SSHAccounts           []SSHAccount `json:"sshAccounts"`
	// TunnelBackend: what DNSTT/Slipstream forward to: "socks" (default)
	// or "ssh" (the built-in SSH server; client then speaks SSH through
	// the DNS tunnel — see README "SSH inside DNS tunnel").
	TunnelBackend string `json:"tunnelBackend"`
	// --- Self-update (v1.1.0) ---
	UpdateAutoCheck   bool   `json:"updateAutoCheck"`
	UpdateAutoInstall bool   `json:"updateAutoInstall"`
	UpdateChannel     string `json:"updateChannel"` // stable|prerelease
}

// SSHAccount is one forwarding-only SSH login. Password (simple accounts)
// and PrivateKeyPEM (advanced accounts) are stored in the 0600 config file,
// exactly like the SOCKS credentials already were, because the panel must
// be able to render copy-paste client configs (Nekoray links etc.) at any
// time. They are never returned by the generic /api/config endpoint.
type SSHAccount struct {
	Name          string `json:"name"` // label, e.g. "simple" / "advanced"
	Kind          string `json:"kind"` // simple|advanced
	Username      string `json:"username"`
	Password      string `json:"password,omitempty"`      // simple only
	PublicKey     string `json:"publicKey,omitempty"`     // advanced: authorized_keys line
	PrivateKeyPEM string `json:"privateKeyPem,omitempty"` // advanced: for output/download
	Enabled       bool   `json:"enabled"`
	Expires       string `json:"expires,omitempty"` // YYYY-MM-DD, empty = never
	MaxSessions   int    `json:"maxSessions"`       // 0 = default
	Created       string `json:"created,omitempty"`
}

func defaultConfig() *Config {
	return &Config{
		DNSListen: "0.0.0.0:53", DnsttBackend: "127.0.0.1:5301", SlipBackend: "127.0.0.1:5302",
		SocksListen: "127.0.0.1:18080", SocksAuth: true,
		Resolvers:    []string{"8.8.8.8:53", "1.1.1.1:53"},
		DoHResolvers: []string{"https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"},
		DoTResolvers: []string{"dns.google:853", "1.1.1.1:853"},
		MTU:          1232, Congestion: "bbr", KeepAliveMs: 400, UnknownSuffix: "refused",
		PanelListen: "0.0.0.0:18443", PanelTLS: true, Remark: "My DNS Tunnel",
		EnableDnstt: true, EnableSlip: true,
		SSHEnabled: true, SSHListen: "0.0.0.0:2222", TunnelBackend: "socks",
		UpdateAutoCheck: true, UpdateAutoInstall: false, UpdateChannel: "stable",
	}
}

// applyBaseDomain fills derived domains/hosts when empty.
func (c *Config) applyBaseDomain() {
	b := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(c.BaseDomain)), ".")
	c.BaseDomain = b
	if b == "" {
		return
	}
	if c.DnsttDomain == "" {
		c.DnsttDomain = "t." + b
	}
	if c.SlipDomain == "" {
		c.SlipDomain = "s." + b
	}
	if c.DnsttNSHost == "" {
		c.DnsttNSHost = "tns." + b
	}
	if c.SlipNSHost == "" {
		c.SlipNSHost = "sns." + b
	}
}

func (c *Config) configured() bool {
	return c.DnsttDomain != "" && c.SlipDomain != "" &&
		!strings.HasSuffix(c.DnsttDomain, "example.com") && !strings.HasSuffix(c.SlipDomain, "example.com")
}

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`)

func validDomain(s string) bool { return len(s) <= 253 && domainRe.MatchString(strings.ToLower(s)) }

func (c *Config) validate() error {
	c.applyBaseDomain()
	for name, d := range map[string]string{"baseDomain": c.BaseDomain, "dnsttDomain": c.DnsttDomain, "slipDomain": c.SlipDomain, "dnsttNsHost": c.DnsttNSHost, "slipNsHost": c.SlipNSHost} {
		if d != "" && !validDomain(d) {
			return fmt.Errorf("%s %q is not a valid domain", name, d)
		}
	}
	if c.DnsttDomain != "" && c.DnsttDomain == c.SlipDomain {
		return fmt.Errorf("dnsttDomain and slipDomain must be different (the demux routes by domain)")
	}
	if c.PublicIP != "" && net.ParseIP(c.PublicIP) == nil {
		return fmt.Errorf("publicIp %q is not a valid IP", c.PublicIP)
	}
	for name, a := range map[string]string{"dnsListen": c.DNSListen, "dnsttBackend": c.DnsttBackend, "slipBackend": c.SlipBackend, "socksListen": c.SocksListen, "panelListen": c.PanelListen} {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("%s %q must be host:port: %v", name, a, err)
		}
	}
	if !c.AllowNonLoopbackSocks {
		host, _, _ := net.SplitHostPort(c.SocksListen)
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("socksListen must be loopback (127.0.0.1) unless allowNonLoopbackSocks is set — a public SOCKS port is an open proxy")
		}
	}
	if c.SocksAuth && (c.SocksUser == "" || c.SocksPass == "") {
		return fmt.Errorf("socksAuth is on but socksUser/socksPass are empty")
	}
	if len(c.SocksUser) > 255 || len(c.SocksPass) > 255 {
		return fmt.Errorf("socks credentials must be <=255 bytes")
	}
	if c.MTU < 512 || c.MTU > 4096 {
		return fmt.Errorf("mtu must be 512..4096 (default 1232)")
	}
	if c.Congestion != "bbr" && c.Congestion != "dcubic" {
		return fmt.Errorf("congestion must be bbr or dcubic")
	}
	if c.KeepAliveMs < 0 || c.KeepAliveMs > 60000 {
		return fmt.Errorf("keepAliveMs must be 0..60000")
	}
	if c.UnknownSuffix != "refused" && c.UnknownSuffix != "drop" {
		return fmt.Errorf("unknownSuffix must be refused or drop")
	}
	if !c.PanelTLS && !c.AllowInsecurePanel {
		host, _, _ := net.SplitHostPort(c.PanelListen)
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("panelTls off on a public bind requires allowInsecurePanel=true (password would travel in plain HTTP)")
		}
	}
	if c.TunnelBackend == "" {
		c.TunnelBackend = "socks"
	}
	if c.TunnelBackend != "socks" && c.TunnelBackend != "ssh" {
		return fmt.Errorf("tunnelBackend must be socks or ssh")
	}
	if c.UpdateChannel == "" {
		c.UpdateChannel = "stable"
	}
	if c.UpdateChannel != "stable" && c.UpdateChannel != "prerelease" {
		return fmt.Errorf("updateChannel must be stable or prerelease")
	}
	if err := c.validateBinds(); err != nil {
		return err
	}
	if err := c.validateSSHAccounts(); err != nil {
		return err
	}
	for _, r := range c.Resolvers {
		if _, _, err := net.SplitHostPort(r); err != nil {
			return fmt.Errorf("resolver %q must be host:port", r)
		}
	}
	return nil
}

type Paths struct {
	Config string
	Data   string
	Bin    string
	Log    string
}

func (p Paths) dnsttPriv() string        { return filepath.Join(p.Data, "dnstt.key") }
func (p Paths) dnsttPub() string         { return filepath.Join(p.Data, "dnstt.pub") }
func (p Paths) slipCert() string         { return filepath.Join(p.Data, "slipstream-cert.pem") }
func (p Paths) slipKey() string          { return filepath.Join(p.Data, "slipstream-key.pem") }
func (p Paths) slipSeed() string         { return filepath.Join(p.Data, "slipstream-reset-seed") }
func (p Paths) panelCert() string        { return filepath.Join(p.Data, "panel-cert.pem") }
func (p Paths) panelKey() string         { return filepath.Join(p.Data, "panel-key.pem") }
func (p Paths) tokenFile() string        { return filepath.Join(p.Data, "internal-token") }
func (p Paths) sshHostKey() string       { return filepath.Join(p.Data, "ssh-host-key.pem") }
func (p Paths) updateStatus() string     { return filepath.Join(p.Data, "update-status.json") }
func (p Paths) updateRequest() string    { return filepath.Join(p.Data, "update-request.json") }
func (p Paths) updateCheckCache() string { return filepath.Join(p.Data, "update-check.json") }
func (p Paths) bin(name string) string {
	return filepath.Join(p.Bin, name)
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := defaultConfig()
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	c.applyBaseDomain()
	return c, nil
}

func saveConfig(path string, c *Config) error {
	if err := c.validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func randString(n int) string {
	const chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}

// ensureKeys creates DNSTT keypair, Slipstream cert/key/seed, panel cert/key, internal token if missing.
func ensureKeys(p Paths, cfg *Config) error {
	if err := os.MkdirAll(p.Data, 0o750); err != nil {
		return err
	}
	if _, err := os.Stat(p.dnsttPriv()); os.IsNotExist(err) {
		if err := genDnsttKeys(p); err != nil {
			return err
		}
	}
	if _, err := os.Stat(p.slipCert()); os.IsNotExist(err) {
		cn := cfg.SlipDomain
		if cn == "" {
			cn = "slipstream"
		}
		if err := genSelfSigned(p.slipCert(), p.slipKey(), cn, nil); err != nil {
			return err
		}
	}
	// slipstream-server requires the reset seed file to contain exactly
	// 32 hex chars; regenerate if missing or invalid.
	seedOK := false
	if b, err := os.ReadFile(p.slipSeed()); err == nil {
		t := strings.TrimSpace(string(b))
		if len(t) == 32 {
			if _, err := hex.DecodeString(t); err == nil {
				seedOK = true
			}
		}
	}
	if !seedOK {
		seed := make([]byte, 16)
		rand.Read(seed)
		if err := os.WriteFile(p.slipSeed(), []byte(hex.EncodeToString(seed)), 0o600); err != nil {
			return err
		}
	}
	if _, err := os.Stat(p.panelCert()); os.IsNotExist(err) {
		var ips []net.IP
		if cfg.PublicIP != "" {
			ips = append(ips, net.ParseIP(cfg.PublicIP))
		}
		ips = append(ips, net.ParseIP("127.0.0.1"))
		if err := genSelfSigned(p.panelCert(), p.panelKey(), "dnspanel", ips); err != nil {
			return err
		}
	}
	if _, err := os.Stat(p.tokenFile()); os.IsNotExist(err) {
		if err := os.WriteFile(p.tokenFile(), []byte(randString(48)), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// genDnsttKeys: X25519 keypair, hex-encoded like dnstt-server -gen-key.
func genDnsttKeys(p Paths) error {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p.dnsttPriv(), []byte(hex.EncodeToString(priv.Bytes())+"\n"), 0o600); err != nil {
		return err
	}
	return os.WriteFile(p.dnsttPub(), []byte(hex.EncodeToString(priv.PublicKey().Bytes())+"\n"), 0o644)
}

func dnsttPubkey(p Paths) string {
	b, err := os.ReadFile(p.dnsttPub())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func genSelfSigned(certPath, keyPath, cn string, ips []net.IP) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
	}
	if validDomain(cn) {
		tmpl.DNSNames = []string{cn}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer}), 0o600)
}

func certFingerprint(certPath string) (string, []byte) {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return "", nil
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", nil
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), block.Bytes
}
