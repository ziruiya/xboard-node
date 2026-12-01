# Custom Outbounds

## Quick Example

```json
{
  "custom_outbounds": [
    {
      "tag": "warp",
      "protocol": "wireguard",
      "settings": {
        "peers": [{"address": "162.159.195.1"}],
        "private_key": "aMzA..."
      }
    },
    {
      "tag": "us-proxy",
      "protocol": "socks",
      "settings": {"servers": [{"address": "1.2.3.4", "port": 1080}]},
      "proxy_tag": "warp"
    }
  ]
}
```

## Settings Format

The canonical panel format is Xray-style settings. For sing-box, the kernel
translates the first `servers` or `vnext` entry into sing-box's flat outbound
fields:

| Protocol | Xray-style fields | Sing-box fields |
|----------|-------------------|-----------------|
| socks, http | `servers[0].address`, `port`, `users[0].user`, `pass` | `server`, `server_port`, `username`, `password` |
| vmess | `vnext[0].address`, `port`, `users[0].id`, `alterId`, `security` | `server`, `server_port`, `uuid`, `alter_id`, `security` |
| vless | `vnext[0].address`, `port`, `users[0].id`, `flow` | `server`, `server_port`, `uuid`, `flow` |
| trojan | `servers[0].address`, `port`, `password` | `server`, `server_port`, `password` |
| shadowsocks | `servers[0].address`, `port`, `method`, `password` | `server`, `server_port`, `method`, `password` |

Sing-box-native flat settings are also accepted and passed through unchanged.

## Supported Protocols

| Protocol | Xray | Sing-box |
|----------|------|----------|
| vmess | ✅ | ✅ |
| vless | ✅ | ✅ |
| trojan | ✅ | ✅ |
| shadowsocks | ✅ | ✅ |
| socks | ✅ | ✅ |
| http | ✅ | ✅ |
| wireguard | ✅ | ✅ |
| tuic | ❌ | ✅ |
| hysteria2 | ❌ | ✅ |
| anytls | ❌ | ✅ |
| naive | ❌ | ✅ |
| mieru | ❌ | ✅ |

## Core Fields

| Field | Required | Description |
|-------|----------|-------------|
| `tag` | ✅ | Outbound tag, referenced in routes |
| `protocol` | ✅ | Protocol type |
| `settings` | ✅ | Protocol-specific configuration |
| `proxy_tag` | ❌ | Chain to another outbound (references its tag) |

## Best Practices

- **Prefer** `custom_outbounds`: panel-managed, cross-kernel compatible
- **Use** `kernel.custom_outbound` only: when native fields are needed
