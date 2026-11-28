// Package config loads ferret.yaml (bootstrap settings only; everything else lives in the DB).
package config

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen        Listen         `yaml:"listen"`
	PublicURL     string         `yaml:"public_url"`
	SSHPublicHost string         `yaml:"ssh_public_host"` // host[:port] users ssh to; default host of public_url + listen.ssh port
	DataDir       string         `yaml:"data_dir"`
	MasterKeyFile string         `yaml:"master_key_file"`
	MasterKeyEnv  string         `yaml:"master_key_env"` // name of env var holding the key (alternative to file)
	OldMasterKeys []string       `yaml:"old_master_key_files"`
	JumpSuffix    string         `yaml:"jump_suffix"`
	EgressIPs     []string       `yaml:"egress_ips"` // source-address for target certificates
	OIDC          []OIDCProvider `yaml:"oidc"`
	Log           Log            `yaml:"log"`
	Banner        string         `yaml:"banner"`
	// ReservedLogins are never produced by "$user" in policies (default root, toor, admin,
	// administrator; an explicit empty list disables the check).
	ReservedLogins []string `yaml:"reserved_logins"`
	Dev            bool     `yaml:"dev"` // relaxes cookie Secure flag for http://localhost
}

type Listen struct {
	SSH            string   `yaml:"ssh"`
	HTTP           string   `yaml:"http"`
	Metrics        string   `yaml:"metrics"` // optional separate listener for /metrics
	ProxyProtocol  bool     `yaml:"proxy_protocol"`
	TrustedProxies []string `yaml:"trusted_proxies"`
}

type OIDCProvider struct {
	ID               string            `yaml:"id"`
	Name             string            `yaml:"name"`
	Issuer           string            `yaml:"issuer"`
	ClientID         string            `yaml:"client_id"`
	ClientSecret     string            `yaml:"client_secret"`
	ClientSecretFile string            `yaml:"client_secret_file"`
	Scopes           []string          `yaml:"scopes"`
	GroupsClaim      string            `yaml:"groups_claim"`   // dotted path, default "groups"
	UsernameClaim    string            `yaml:"username_claim"` // default "preferred_username"
	GroupMap         map[string]string `yaml:"group_map"`      // IdP group → Ferret group (empty = take as-is)
	RoleMap          map[string]string `yaml:"role_map"`       // IdP group → Ferret role
	AllowedGroups    []string          `yaml:"allowed_groups"` // if set, login requires membership
	AutoCreate       *bool             `yaml:"auto_create"`    // JIT provisioning, default true
	// AssumeFreshReauth treats an explicit re-authentication round trip (prompt=login, max_age=0)
	// as fresh even if the IdP does not return an auth_time claim (e.g. Dex). Only enable it for
	// IdPs that really prompt for credentials on prompt=login; otherwise a browser confirmation
	// can be completed with a silent SSO redirect.
	AssumeFreshReauth bool `yaml:"assume_fresh_reauth"`
}

type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"` // json | text
}

// Load reads and validates the config file and applies defaults and FERRET_* env overrides.
func Load(path string) (*Config, error) {
	c := &Config{}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
	}
	c.applyEnv()
	c.defaults()
	return c, c.Validate()
}

// applyEnv applies FERRET_* environment overrides. Every bootstrap setting can be given this way,
// so a container needs no config file (docker compose with a .env file).
func (c *Config) applyEnv() {
	set := func(dst *string, env string) {
		if v := os.Getenv(env); v != "" {
			*dst = v
		}
	}
	list := func(dst *[]string, env string) {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			*dst = splitList(v)
		}
	}
	flag := func(dst *bool, env string) {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			*dst = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
		}
	}
	set(&c.Listen.SSH, "FERRET_LISTEN_SSH")
	set(&c.Listen.HTTP, "FERRET_LISTEN_HTTP")
	set(&c.Listen.Metrics, "FERRET_LISTEN_METRICS")
	flag(&c.Listen.ProxyProtocol, "FERRET_PROXY_PROTOCOL")
	list(&c.Listen.TrustedProxies, "FERRET_TRUSTED_PROXIES")
	set(&c.PublicURL, "FERRET_PUBLIC_URL")
	set(&c.SSHPublicHost, "FERRET_SSH_PUBLIC_HOST")
	set(&c.DataDir, "FERRET_DATA_DIR")
	set(&c.MasterKeyFile, "FERRET_MASTER_KEY_FILE")
	if os.Getenv("FERRET_MASTER_KEY") != "" && c.MasterKeyEnv == "" && c.MasterKeyFile == "" {
		c.MasterKeyEnv = "FERRET_MASTER_KEY"
	}
	set(&c.JumpSuffix, "FERRET_JUMP_SUFFIX")
	list(&c.EgressIPs, "FERRET_EGRESS_IPS")
	list(&c.ReservedLogins, "FERRET_RESERVED_LOGINS")
	set(&c.Banner, "FERRET_BANNER")
	flag(&c.Dev, "FERRET_DEV")
	set(&c.Log.Level, "FERRET_LOG_LEVEL")
	set(&c.Log.Format, "FERRET_LOG_FORMAT")

	// One OIDC provider can be configured through the environment (more need ferret.yaml).
	if iss := os.Getenv("FERRET_OIDC_ISSUER"); iss != "" {
		p := OIDCProvider{ID: "sso", Issuer: iss}
		set(&p.ID, "FERRET_OIDC_ID")
		set(&p.Name, "FERRET_OIDC_NAME")
		set(&p.ClientID, "FERRET_OIDC_CLIENT_ID")
		set(&p.ClientSecret, "FERRET_OIDC_CLIENT_SECRET")
		set(&p.ClientSecretFile, "FERRET_OIDC_CLIENT_SECRET_FILE")
		set(&p.GroupsClaim, "FERRET_OIDC_GROUPS_CLAIM")
		set(&p.UsernameClaim, "FERRET_OIDC_USERNAME_CLAIM")
		list(&p.Scopes, "FERRET_OIDC_SCOPES")
		list(&p.AllowedGroups, "FERRET_OIDC_ALLOWED_GROUPS")
		if v := os.Getenv("FERRET_OIDC_ROLE_MAP"); v != "" {
			p.RoleMap = splitMap(v)
		}
		if v := os.Getenv("FERRET_OIDC_GROUP_MAP"); v != "" {
			p.GroupMap = splitMap(v)
		}
		flag(&p.AssumeFreshReauth, "FERRET_OIDC_ASSUME_FRESH_REAUTH")
		if v := strings.TrimSpace(os.Getenv("FERRET_OIDC_AUTO_CREATE")); v != "" {
			b := v == "1" || strings.EqualFold(v, "true")
			p.AutoCreate = &b
		}
		replaced := false
		for i := range c.OIDC {
			if c.OIDC[i].ID == p.ID {
				c.OIDC[i], replaced = p, true
			}
		}
		if !replaced {
			c.OIDC = append(c.OIDC, p)
		}
	}
}

// splitList splits "a, b,c" into trimmed non-empty items.
func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// splitMap parses "group=role, other=role".
func splitMap(v string) map[string]string {
	out := map[string]string{}
	for _, kv := range splitList(v) {
		k, val, ok := strings.Cut(kv, "=")
		if ok && strings.TrimSpace(k) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
	}
	return out
}

func (c *Config) defaults() {
	if c.Listen.SSH == "" {
		c.Listen.SSH = ":2222"
	}
	if c.Listen.HTTP == "" {
		c.Listen.HTTP = ":8080"
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/ferret"
	}
	if c.JumpSuffix == "" {
		c.JumpSuffix = ".ferret"
	}
	if !strings.HasPrefix(c.JumpSuffix, ".") {
		c.JumpSuffix = "." + c.JumpSuffix
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "json"
	}
	if c.Banner == "" {
		c.Banner = "This session is recorded and audited by Ferret.\n"
	}
	for i := range c.OIDC {
		p := &c.OIDC[i]
		if p.GroupsClaim == "" {
			p.GroupsClaim = "groups"
		}
		if p.UsernameClaim == "" {
			p.UsernameClaim = "preferred_username"
		}
		if len(p.Scopes) == 0 {
			p.Scopes = []string{"openid", "profile", "email", "groups", "offline_access"}
		}
		if p.Name == "" {
			p.Name = p.ID
		}
	}
}

// Validate checks required fields and formats.
func (c *Config) Validate() error {
	var errs []string
	if c.PublicURL == "" {
		errs = append(errs, "public_url is required")
	} else if u, err := url.Parse(c.PublicURL); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		errs = append(errs, "public_url must be an absolute http(s) URL")
	} else if u.Scheme == "http" && !c.Dev {
		errs = append(errs, "public_url must use https (set dev: true for local http)")
	}
	if c.MasterKeyFile == "" && c.MasterKeyEnv == "" {
		errs = append(errs, "master_key_file (or FERRET_MASTER_KEY) is required")
	}
	for _, p := range c.Listen.TrustedProxies {
		if _, err := netip.ParsePrefix(strings.TrimSpace(p)); err != nil {
			if _, err2 := netip.ParseAddr(strings.TrimSpace(p)); err2 != nil {
				errs = append(errs, fmt.Sprintf("trusted_proxies: invalid %q", p))
			}
		}
	}
	seen := map[string]bool{}
	for _, p := range c.OIDC {
		if p.ID == "" || p.Issuer == "" || p.ClientID == "" {
			errs = append(errs, "oidc: id, issuer and client_id are required")
		}
		if seen[p.ID] {
			errs = append(errs, "oidc: duplicate id "+p.ID)
		}
		seen[p.ID] = true
	}
	if len(errs) > 0 {
		return fmt.Errorf("config: %s", strings.Join(errs, "; "))
	}
	return nil
}

// TrustedProxyPrefixes returns the parsed trusted proxy list.
func (c *Config) TrustedProxyPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range c.Listen.TrustedProxies {
		p = strings.TrimSpace(p)
		if pr, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pr)
		} else if a, err := netip.ParseAddr(p); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// Path joins a file name to the data dir.
func (c *Config) Path(name string) string { return filepath.Join(c.DataDir, name) }

// SecretFor returns the client secret (inline or file).
func (p *OIDCProvider) SecretFor() (string, error) {
	if p.ClientSecretFile != "" {
		b, err := os.ReadFile(p.ClientSecretFile)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return p.ClientSecret, nil
}

// SSHHost returns the host[:port] users should ssh to.
func (c *Config) SSHHost() string {
	if c.SSHPublicHost != "" {
		return c.SSHPublicHost
	}
	u, err := url.Parse(c.PublicURL)
	host := "localhost"
	if err == nil {
		host = u.Hostname()
	}
	_, port, _ := strings.Cut(c.Listen.SSH, ":")
	if port == "" || port == "22" {
		return host
	}
	return host + ":" + port
}

// Durations used across the server (not configurable in v1; centralised for tests).
var (
	BrowserApprovalTTL = 2 * time.Minute
	WebSessionTTL      = 12 * time.Hour
	TargetCertTTL      = 2 * time.Minute
	UserCertTTL        = 8 * time.Hour
	ReauthWindow       = 10 * time.Minute
)
