# Custom Routes

## Quick Example

```json
{
  "custom_route_rules": [
    {
      "name": "direct-example",
      "match": {"domain_suffixes": ["example.com"]},
      "action": {"type": "direct"}
    },
    {
      "name": "block-ads",
      "match": {"domains": ["ads.example.com"]},
      "action": {"type": "block"}
    },
    {
      "name": "route-warp",
      "match": {"ip_cidrs": ["1.1.1.0/24"], "ports": ["80", "443"]},
      "action": {"type": "route", "target": "warp-out"}
    }
  ]
}
```

## Match Conditions

| Condition | Description | Example |
|-----------|-------------|---------|
| `domains` | Exact domain match | `["api.example.com"]` |
| `domain_suffixes` | Suffix match | `["example.com"]` |
| `ip_cidrs` | IP CIDR ranges | `["10.0.0.0/8"]` |
| `ports` | Port (single or range) | `["443", "8000-9000"]` |
| `networks` | Protocol | `["tcp"]` or `["udp"]` |
| `source_cidrs` | Source IP CIDR | `["192.168.1.0/24"]` |
| `source_ports` | Source port | `["1024-65535"]` |

## Action Types

| Action | Description |
|--------|-------------|
| `{"type": "direct"}` | Direct connection, bypass proxy |
| `{"type": "block"}` | Block connection |
| `{"type": "route", "target": "tag"}` | Route to specified outbound (by tag) |

## Application Order

Rules are evaluated in the order below; the first matching rule wins.
The order is per kernel, because the two kernels emit panel-issued
sources in a different relative order (see `buildRoutes` in
`internal/kernel/singbox/config.go` and `buildRoutingWithBlockTag` in
`internal/kernel/xray/config.go`).

### Sing-box

1. Local kcfg raw routes (`CustomRoute` from the local node config file)
2. Built-in private-range block rules (SSRF guard)
3. Panel raw routes (`CustomRoutes` issued by the panel)
4. Structured `custom_route_rules` (`CustomRouteRules`)
5. Panel routes (`Routes`)

### Xray

1. Local kcfg raw routes (`CustomRoute` from the local node config file)
2. Built-in private-range block rules (SSRF guard)
3. Structured `custom_route_rules` (`CustomRouteRules`)
4. Panel raw routes (`CustomRoutes` issued by the panel)
5. Panel routes (`Routes`)

Notes:

- Local kcfg raw routes are the only source placed before the
  private-range block. They are the operator's local escape hatch
  (e.g. allowing one specific loopback target through the block for
  local health checks).
- Panel-issued rules — whether raw (`CustomRoutes`) or structured
  (`CustomRouteRules`) — are always emitted after the private-range
  block, so they can never allow traffic to private ranges past the
  block. Panel rules remain the highest-priority overrides for
  non-private traffic only, in the per-kernel relative order above.

## Kernel Compatibility

| Feature | Xray | Sing-box |
|---------|------|----------|
| All match conditions | ✅ | ✅ |
| direct / block / route | ✅ | ✅ |

## Best Practices

- **Prefer** `custom_route_rules`: cross-kernel compatible, panel-managed
- **Use** `custom_routes` only: when native features are needed (e.g., load balancing)
