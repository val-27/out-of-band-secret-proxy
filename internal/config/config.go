package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Config is the top-level proxy configuration.
type Config struct {
	ListenAddr string            `json:"listen_addr"`
	CACertFile string            `json:"ca_cert_file"`
	CAKeyFile  string            `json:"ca_key_file"`
	LogLevel   string            `json:"log_level"`
	Rules      map[string]HostRule `json:"rules"`
	// DefaultDeny is always true for this proxy; kept for clarity in config docs.
	DefaultDeny bool `json:"default_deny"`
}

// HostRule describes allowlist + injection for one hostname (exact or *.suffix).
type HostRule struct {
	// Allow must be true for the host to be reachable. Omitted/false = deny.
	Allow bool `json:"allow"`
	// Inject maps header name -> value. Values may use ${ENV_NAME} expansion.
	Inject map[string]string `json:"inject"`
	// StripRequestHeaders removes these headers from the client request before forward.
	// Authorization is always stripped when Inject sets Authorization.
	StripRequestHeaders []string `json:"strip_request_headers"`
	// StripResponseHeaders removes these headers from upstream responses.
	StripResponseHeaders []string `json:"strip_response_headers"`
}

// Load reads and validates JSON config from path, expanding ${ENV} in inject values.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.Rules == nil {
		cfg.Rules = map[string]HostRule{}
	}
	cfg.DefaultDeny = true

	for host, rule := range cfg.Rules {
		expanded := make(map[string]string, len(rule.Inject))
		for k, v := range rule.Inject {
			val, err := expandEnv(v)
			if err != nil {
				return nil, fmt.Errorf("host %q inject %q: %w", host, k, err)
			}
			expanded[k] = val
		}
		rule.Inject = expanded
		cfg.Rules[host] = rule
	}
	return &cfg, nil
}

func expandEnv(v string) (string, error) {
	var missing []string
	out := os.Expand(v, func(key string) string {
		val, ok := os.LookupEnv(key)
		if !ok || val == "" {
			missing = append(missing, key)
			return ""
		}
		return val
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("missing or empty env: %s", strings.Join(missing, ", "))
	}
	return out, nil
}

// MatchRule finds the best rule for host (exact match, then longest *.suffix).
// Returns the rule, matched pattern, and whether allowed.
func (c *Config) MatchRule(host string) (HostRule, string, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := splitHostPort(host); err == nil {
		host = h
	}

	if rule, ok := c.Rules[host]; ok {
		return rule, host, rule.Allow
	}

	var best string
	var bestRule HostRule
	found := false
	for pattern, rule := range c.Rules {
		if !strings.HasPrefix(pattern, "*.") {
			continue
		}
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(host, suffix) || host == pattern[2:] {
			if !found || len(pattern) > len(best) {
				best = pattern
				bestRule = rule
				found = true
			}
		}
	}
	if found {
		return bestRule, best, bestRule.Allow
	}
	return HostRule{}, "", false
}

func splitHostPort(hostport string) (host, port string, err error) {
	// net.SplitHostPort requires brackets for IPv6; keep simple for hostnames.
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		// avoid treating bare IPv6 as host:port
		if strings.Count(hostport, ":") == 1 {
			return hostport[:i], hostport[i+1:], nil
		}
	}
	return hostport, "", fmt.Errorf("no port")
}
