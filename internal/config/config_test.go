package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatchRuleExactAndWildcard(t *testing.T) {
	cfg := &Config{
		Rules: map[string]HostRule{
			"api.openai.com": {Allow: true, Inject: map[string]string{"Authorization": "Bearer x"}},
			"*.github.com":   {Allow: true},
			"evil.com":       {Allow: false},
		},
	}

	rule, pat, ok := cfg.MatchRule("api.openai.com")
	if !ok || pat != "api.openai.com" || rule.Inject["Authorization"] != "Bearer x" {
		t.Fatalf("exact: ok=%v pat=%q rule=%+v", ok, pat, rule)
	}

	rule, pat, ok = cfg.MatchRule("api.github.com")
	if !ok || pat != "*.github.com" {
		t.Fatalf("wildcard: ok=%v pat=%q", ok, pat)
	}

	_, _, ok = cfg.MatchRule("not-allowed.example")
	if ok {
		t.Fatal("expected deny for unknown host")
	}

	_, _, ok = cfg.MatchRule("evil.com")
	if ok {
		t.Fatal("allow:false must deny")
	}

	// host:port
	_, pat, ok = cfg.MatchRule("api.openai.com:443")
	if !ok || pat != "api.openai.com" {
		t.Fatalf("hostport: ok=%v pat=%q", ok, pat)
	}
}

func TestLoadExpandEnv(t *testing.T) {
	t.Setenv("DEMO_TOKEN", "secret-token-value")
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	body := `{
		"listen_addr": ":9090",
		"rules": {
			"httpbin.org": {
				"allow": true,
				"inject": {
					"Authorization": "Bearer ${DEMO_TOKEN}",
					"X-Custom": "static"
				}
			}
		}
	}`
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":9090" {
		t.Fatalf("listen %q", cfg.ListenAddr)
	}
	r := cfg.Rules["httpbin.org"]
	if r.Inject["Authorization"] != "Bearer secret-token-value" {
		t.Fatalf("inject expand: %q", r.Inject["Authorization"])
	}
	if r.Inject["X-Custom"] != "static" {
		t.Fatalf("static inject: %q", r.Inject["X-Custom"])
	}
}

func TestLoadMissingEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	body := `{"rules":{"x.com":{"allow":true,"inject":{"Authorization":"Bearer ${MISSING_OOB_VAR}"}}}}`
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for missing env")
	}
}
