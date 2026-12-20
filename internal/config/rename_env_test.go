package config

import "testing"

// FP-N-35: neutral PANEL_* names take precedence; legacy names fall back.
func TestPANELENVPriorityAndFallback(t *testing.T) {
	t.Setenv("PANEL_URL", "https://new.example.com")
	t.Setenv("API_HOST", "https://old.example.com")
	t.Setenv("PANEL_TOKEN", "new-token")
	t.Setenv("API_KEY", "old-token")
	t.Setenv("PANEL_NODE_ID", "9")
	t.Setenv("NODE_ID", "3")
	t.Setenv("PANEL_KERNEL", "xray")
	t.Setenv("PANEL_DOMAIN", "new.example.com")
	cfg := &Config{}
	cfg.applyEnvOverrides()
	if cfg.Panel.URL != "https://new.example.com" || cfg.Panel.Token != "new-token" || cfg.Panel.NodeID != 9 {
		t.Fatalf("panel = %+v", cfg.Panel)
	}
	if cfg.Kernel.Type != "xray" || cfg.Cert.Domain != "new.example.com" || !cfg.Cert.AutoTLS {
		t.Fatalf("kernel/cert = %+v %+v", cfg.Kernel, cfg.Cert)
	}

	t.Setenv("PANEL_URL", "")
	t.Setenv("PANEL_TOKEN", "")
	t.Setenv("PANEL_NODE_ID", "")
	cfg2 := &Config{}
	cfg2.applyEnvOverrides()
	if cfg2.Panel.URL != "https://old.example.com" || cfg2.Panel.Token != "old-token" || cfg2.Panel.NodeID != 3 {
		t.Fatalf("legacy fallback panel = %+v", cfg2.Panel)
	}
}
