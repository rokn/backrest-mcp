package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Mode controls which tools are exposed to the MCP client.
type Mode string

const (
	// ModeReadOnly exposes only tools that read state (default).
	ModeReadOnly Mode = "readonly"
	// ModeOperate additionally exposes non-destructive actions: run a backup,
	// check/stats/index/unlock a repo, cancel an operation, pause a plan.
	ModeOperate Mode = "operate"
	// ModeFull additionally exposes destructive actions: forget snapshots,
	// prune, and restore.
	ModeFull Mode = "full"
)

func (m Mode) allows(required Mode) bool {
	rank := map[Mode]int{ModeReadOnly: 0, ModeOperate: 1, ModeFull: 2}
	return rank[m] >= rank[required]
}

// Config is the process configuration, read from the environment.
//
// Every secret can be supplied either directly (FOO) or via a file (FOO_FILE),
// which is the recommended way with Docker/Kubernetes secrets. Secrets are
// removed from the process environment as soon as they are read.
type Config struct {
	BackrestURL        string
	Username           string
	Password           string // secret
	InsecureSkipVerify bool
	CACertFile         string
	RequestTimeout     time.Duration

	Mode             Mode
	ShowHookCommands bool
	MaxLogBytes      int

	Transport                string // "stdio" or "http"
	HTTPAddr                 string
	HTTPAuthToken            string // secret
	AllowUnauthenticatedHTTP bool
}

func loadConfig() (*Config, error) {
	c := &Config{
		BackrestURL:    strings.TrimRight(os.Getenv("BACKREST_URL"), "/"),
		Username:       os.Getenv("BACKREST_USERNAME"),
		CACertFile:     os.Getenv("BACKREST_CA_CERT_FILE"),
		Mode:           Mode(strings.ToLower(envOr("BACKREST_MCP_MODE", string(ModeReadOnly)))),
		Transport:      strings.ToLower(envOr("MCP_TRANSPORT", "stdio")),
		HTTPAddr:       envOr("MCP_HTTP_ADDR", "127.0.0.1:8080"),
		RequestTimeout: 30 * time.Second,
		MaxLogBytes:    32 * 1024,
	}
	var err error
	if c.Password, err = secretEnv("BACKREST_PASSWORD"); err != nil {
		return nil, err
	}
	if c.HTTPAuthToken, err = secretEnv("MCP_AUTH_TOKEN"); err != nil {
		return nil, err
	}
	if c.InsecureSkipVerify, err = boolEnv("BACKREST_INSECURE_SKIP_VERIFY"); err != nil {
		return nil, err
	}
	if c.ShowHookCommands, err = boolEnv("BACKREST_MCP_SHOW_HOOK_COMMANDS"); err != nil {
		return nil, err
	}
	if c.AllowUnauthenticatedHTTP, err = boolEnv("MCP_HTTP_ALLOW_UNAUTHENTICATED"); err != nil {
		return nil, err
	}
	if v := os.Getenv("BACKREST_TIMEOUT"); v != "" {
		if c.RequestTimeout, err = time.ParseDuration(v); err != nil {
			return nil, fmt.Errorf("BACKREST_TIMEOUT: %w", err)
		}
	}
	if v := os.Getenv("BACKREST_MCP_MAX_LOG_BYTES"); v != "" {
		if c.MaxLogBytes, err = strconv.Atoi(v); err != nil || c.MaxLogBytes <= 0 {
			return nil, fmt.Errorf("BACKREST_MCP_MAX_LOG_BYTES must be a positive integer")
		}
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	if c.BackrestURL == "" {
		return errors.New("BACKREST_URL is required (e.g. http://localhost:9898)")
	}
	u, err := url.Parse(c.BackrestURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("BACKREST_URL must be an http(s) URL, got %q", c.BackrestURL)
	}
	if u.User != nil {
		return errors.New("BACKREST_URL must not contain credentials; use BACKREST_USERNAME and BACKREST_PASSWORD(_FILE)")
	}
	if (c.Username == "") != (c.Password == "") {
		return errors.New("set both BACKREST_USERNAME and BACKREST_PASSWORD (or BACKREST_PASSWORD_FILE), or neither if backrest auth is disabled")
	}
	switch c.Mode {
	case ModeReadOnly, ModeOperate, ModeFull:
	default:
		return fmt.Errorf("BACKREST_MCP_MODE must be one of readonly, operate, full; got %q", c.Mode)
	}
	switch c.Transport {
	case "stdio":
	case "http":
		if c.HTTPAuthToken == "" && !c.AllowUnauthenticatedHTTP {
			return errors.New("MCP_TRANSPORT=http requires MCP_AUTH_TOKEN (or MCP_AUTH_TOKEN_FILE); set MCP_HTTP_ALLOW_UNAUTHENTICATED=true only behind an authenticating proxy")
		}
		if c.HTTPAuthToken != "" && len(c.HTTPAuthToken) < 32 {
			return errors.New("MCP_AUTH_TOKEN must be at least 32 characters (try: openssl rand -hex 32)")
		}
	default:
		return fmt.Errorf("MCP_TRANSPORT must be stdio or http; got %q", c.Transport)
	}

	if u.Scheme == "http" && c.Password != "" && !isPrivateHost(u.Hostname()) {
		slog.Warn("BACKREST_URL uses plain http to a non-loopback host; backrest credentials are sent unencrypted on every request. Prefer https or a private network.", "host", u.Hostname())
	}
	if c.InsecureSkipVerify {
		slog.Warn("BACKREST_INSECURE_SKIP_VERIFY is enabled; TLS certificates are not verified")
	}
	return nil
}

// isPrivateHost is a heuristic for "traffic stays on this machine or LAN":
// loopback/private IPs, single-label names (Docker/compose service names),
// host.docker.internal, and .local/.lan/.internal/.home.arpa names.
func isPrivateHost(h string) bool {
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	if !strings.Contains(h, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".lan", ".internal", ".home.arpa", ".localhost"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func boolEnv(name string) (bool, error) {
	v := os.Getenv(name)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false, got %q", name, v)
	}
	return b, nil
}

// secretEnv reads NAME or the contents of the file at NAME_FILE, then unsets
// both from the environment so the value cannot leak to child processes or
// diagnostics that dump the environment.
func secretEnv(name string) (string, error) {
	defer os.Unsetenv(name)
	defer os.Unsetenv(name + "_FILE")

	direct := os.Getenv(name)
	path := os.Getenv(name + "_FILE")
	if direct != "" && path != "" {
		return "", fmt.Errorf("set only one of %s and %s_FILE", name, name)
	}
	if path == "" {
		return direct, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading %s_FILE: %w", name, err)
	}
	v := strings.TrimRight(string(b), "\r\n")
	if v == "" {
		return "", fmt.Errorf("%s_FILE (%s) is empty", name, path)
	}
	return v, nil
}
