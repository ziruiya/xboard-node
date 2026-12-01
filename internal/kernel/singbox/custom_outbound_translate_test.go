package singbox

import (
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestCustomOutboundXraySettingsTranslation(t *testing.T) {
	tests := []struct {
		name     string
		protocol string
		settings map[string]any
		want     M
	}{
		{
			name:     "socks",
			protocol: "socks",
			settings: map[string]any{
				"servers": []any{map[string]any{
					"address": "1.2.3.4",
					"port":    float64(1080),
					"users":   []any{map[string]any{"user": "alice", "pass": "secret"}},
				}},
				"version":     5,
				"server":      "old-server",
				"server_port": 9,
				"username":    "old-user",
				"password":    "old-pass",
				"extra":       true,
			},
			want: M{
				"type":        "socks",
				"tag":         "proxy",
				"server":      "1.2.3.4",
				"server_port": 1080,
				"username":    "alice",
				"password":    "secret",
				"version":     5,
				"extra":       true,
			},
		},
		{
			name:     "http",
			protocol: "http",
			settings: map[string]any{
				"servers": []any{map[string]any{
					"address": "http.example",
					"port":    float64(8080),
					"users":   []any{map[string]any{"user": "bob", "pass": "pw"}},
				}},
			},
			want: M{
				"type":        "http",
				"tag":         "proxy",
				"server":      "http.example",
				"server_port": 8080,
				"username":    "bob",
				"password":    "pw",
			},
		},
		{
			name:     "vmess",
			protocol: "vmess",
			settings: map[string]any{
				"vnext": []any{map[string]any{
					"address": "vmess.example",
					"port":    float64(443),
					"users": []any{map[string]any{
						"id": "vmess-uuid", "alterId": float64(7), "security": "aes-128-gcm",
					}},
				}},
			},
			want: M{
				"type":        "vmess",
				"tag":         "proxy",
				"server":      "vmess.example",
				"server_port": 443,
				"uuid":        "vmess-uuid",
				"alter_id":    float64(7),
				"security":    "aes-128-gcm",
			},
		},
		{
			name:     "vless",
			protocol: "vless",
			settings: map[string]any{
				"vnext": []any{map[string]any{
					"address": "vless.example",
					"port":    float64(8443),
					"users": []any{map[string]any{
						"id": "vless-uuid", "flow": "xtls-rprx-vision", "encryption": "none",
					}},
				}},
			},
			want: M{
				"type":        "vless",
				"tag":         "proxy",
				"server":      "vless.example",
				"server_port": 8443,
				"uuid":        "vless-uuid",
				"flow":        "xtls-rprx-vision",
			},
		},
		{
			name:     "vmess omits empty security",
			protocol: "vmess",
			settings: map[string]any{
				"vnext": []any{map[string]any{
					"address": "vmess.example",
					"port":    float64(443),
					"users":   []any{map[string]any{"id": "vmess-uuid", "security": ""}},
				}},
			},
			want: M{
				"type":        "vmess",
				"tag":         "proxy",
				"server":      "vmess.example",
				"server_port": 443,
				"uuid":        "vmess-uuid",
			},
		},
		{
			name:     "vless omits empty flow",
			protocol: "vless",
			settings: map[string]any{
				"vnext": []any{map[string]any{
					"address": "vless.example",
					"port":    float64(443),
					"users":   []any{map[string]any{"id": "vless-uuid", "flow": "", "encryption": "none"}},
				}},
			},
			want: M{
				"type":        "vless",
				"tag":         "proxy",
				"server":      "vless.example",
				"server_port": 443,
				"uuid":        "vless-uuid",
			},
		},
		{
			name:     "trojan",
			protocol: "trojan",
			settings: map[string]any{
				"servers": []any{map[string]any{
					"address": "trojan.example", "port": float64(443), "password": "trojan-pass",
				}},
			},
			want: M{
				"type":        "trojan",
				"tag":         "proxy",
				"server":      "trojan.example",
				"server_port": 443,
				"password":    "trojan-pass",
			},
		},
		{
			name:     "shadowsocks",
			protocol: "shadowsocks",
			settings: map[string]any{
				"servers": []any{map[string]any{
					"address": "ss.example", "port": float64(8388), "method": "aes-128-gcm", "password": "ss-pass",
				}},
			},
			want: M{
				"type":        "shadowsocks",
				"tag":         "proxy",
				"server":      "ss.example",
				"server_port": 8388,
				"method":      "aes-128-gcm",
				"password":    "ss-pass",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := outboundConfigToSingbox(model.OutboundConfig{
				Tag: "proxy", Protocol: tt.protocol, Settings: tt.settings,
			})
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("outboundConfigToSingbox() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestCustomOutboundSocksArrayRegression(t *testing.T) {
	got := outboundConfigToSingbox(model.OutboundConfig{
		Tag: "proxy", Protocol: "socks",
		Settings: map[string]any{
			"servers": []any{map[string]any{"address": "1.2.3.4", "port": float64(1080)}},
		},
	})
	want := M{
		"type":        "socks",
		"tag":         "proxy",
		"server":      "1.2.3.4",
		"server_port": 1080,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outboundConfigToSingbox() = %#v, want %#v", got, want)
	}
}

func TestCustomOutboundFlatSettingsPassthrough(t *testing.T) {
	settings := map[string]any{
		"server": "5.6.7.8", "server_port": 1080, "username": "u", "password": "p",
	}
	got := outboundConfigToSingbox(model.OutboundConfig{Tag: "proxy", Protocol: "socks", Settings: settings})
	want := M{
		"type": "socks", "tag": "proxy",
		"server": "5.6.7.8", "server_port": 1080, "username": "u", "password": "p",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outboundConfigToSingbox() = %#v, want %#v", got, want)
	}
}

func TestCustomOutboundWireguardBehaviorUnchanged(t *testing.T) {
	got := outboundConfigToSingbox(model.OutboundConfig{
		Tag: "wg", Protocol: "wireguard",
		Settings: map[string]any{
			"secret_key": "private",
			"peers": []any{map[string]any{
				"public_key": "public", "endpoint": "1.2.3.4:51820",
			}},
		},
	})
	want := M{
		"type":        "wireguard",
		"tag":         "wg",
		"private_key": "private",
		"peers": []M{{
			"public_key": "public",
			"address":    "1.2.3.4",
			"port":       51820,
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outboundConfigToSingbox() = %#v, want %#v", got, want)
	}
}

func TestCustomOutboundEmptyServersFallback(t *testing.T) {
	settings := map[string]any{"servers": []any{}}
	got := outboundConfigToSingbox(model.OutboundConfig{Tag: "proxy", Protocol: "socks", Settings: settings})
	want := M{"type": "socks", "tag": "proxy", "servers": []any{}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outboundConfigToSingbox() = %#v, want %#v", got, want)
	}
}

func TestCustomOutboundInvalidArrayEntryFallback(t *testing.T) {
	settings := map[string]any{"servers": []any{"invalid"}}
	got := outboundConfigToSingbox(model.OutboundConfig{Tag: "proxy", Protocol: "socks", Settings: settings})
	want := M{"type": "socks", "tag": "proxy", "servers": []any{"invalid"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outboundConfigToSingbox() = %#v, want %#v", got, want)
	}
}
