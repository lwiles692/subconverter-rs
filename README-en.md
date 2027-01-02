# subconverter-rs

A fast, memory-safe, zero-dependency proxy subscription converter that transforms subscriptions and node links across Clash, Surge, Sing-Box, Quantumult X, Loon, and more.

[![Build Status](https://github.com/lwiles692/subconverter-rs/actions/workflows/build.yml/badge.svg)](https://github.com/lwiles692/subconverter-rs/actions)
[![GitHub Release](https://img.shields.io/github/v/release/lwiles692/subconverter-rs)](https://github.com/lwiles692/subconverter-rs/releases)
[![License: GPL v3](https://img.shields.io/github/license/lwiles692/subconverter-rs.svg)](./LICENSE)

[简体中文](./README.md) · [Feature & Usage Wiki (中文)](./docs/wiki/README.md) · [Agent Ops & Deployment Guide](./docs/AGENT-OPS.md) · [Releases](https://github.com/lwiles692/subconverter-rs/releases)

## Highlights

- **Drop-In Compatible**: Works with existing `subconverter` links, external configs (including ACL4SSR presets), profiles, templates, and `/sub` API parameters.
- **Modern Protocol Support**: Shadowsocks, ShadowsocksR, VMess, **VLESS** (TCP/TLS, Reality + `xtls-rprx-vision`, WS, HTTPUpgrade, gRPC, HTTP, H2, KCP, QUIC), Trojan, **Snell v1–v6** (`mode`, `userkey`, `reuse`, & `obfs-opts.uri`), HTTP/HTTPS, SOCKS5, WireGuard, Hysteria, Hysteria2, and AnyTLS.
- **Ready to Run Anywhere**: Ships as self-contained packages for Linux, macOS, and Windows with bundled rulesets, presets, and templates — unpack and run with no runtime dependencies.
- **Safer by Default**: Built-in protection against path traversal, malformed regular expressions, and invalid TLS certificates when fetching remote subscriptions and rules.

## Supported Clients

| Client / Format | As Input | As Output | `target` Value |
| --- | :---: | :---: | --- |
| Clash / ClashR / Mihomo | ✓ | ✓ | `clash`, `clashr` |
| Surge 2–6 (VLESS on Surge 6+) | ✓ | ✓ | `surge&ver=2` .. `6` |
| Surfboard | ✓ | ✓ | `surfboard` |
| Sing-Box | × | ✓ | `singbox` |
| Quantumult / Quantumult X | ✓ | ✓ | `quan`, `quanx` |
| Loon | ✓ | ✓ | `loon` |
| Mellow | × | ✓ | `mellow` |
| Shadowsocks (SIP002 / SIP008 / SSD) | ✓ | ✓ | `ss`, `sssub`, `ssd` |
| ShadowsocksR | ✓ | ✓ | `ssr` |
| V2Ray / VLESS / Xray | ✓ | ✓ | `v2ray` |
| Trojan | ✓ | ✓ | `trojan` |
| Mixed Single-Link List | ✓ | ✓ | `mixed` |
| Auto-Detect by Client `User-Agent` | × | ✓ | `auto` |
| Telegram HTTP / SOCKS5 Links | ✓ | × | Input only |

> See the [Protocol & Target Matrix](./docs/wiki/02-protocols-and-targets.md) for per-protocol compatibility details.

## Quick Start

### Option 1: Prebuilt Package (Recommended)

Download the package for your platform from [GitHub Releases](https://github.com/lwiles692/subconverter-rs/releases) (`linux64`, `aarch64`, `armv7`, `linux32`, `darwinarm`, `darwin64`, `win64`, `win32`).

```bash
# Linux / macOS
tar xzf subconverter_linux64.tar.gz
cd subconverter
./subconverter
```

```powershell
# Windows
Expand-Archive subconverter_win64.zip -DestinationPath .
cd subconverter
.\subconverter.exe
```

On first launch, it automatically creates `pref.toml` from `pref.example.toml` and listens on port `25500`.

### Option 2: Docker

```bash
docker build -t subconverter:latest .
docker run -d --name subconverter --restart=always -p 25500:25500 subconverter:latest
```

### Convert Your First Subscription

URL-encode your subscription link (join multiple subscriptions with `|` before encoding) and request `/sub`:

```text
http://127.0.0.1:25500/sub?target=clash&url=<URL-ENCODED-SUBSCRIPTION>
```

Verify the service is running:

```bash
curl http://127.0.0.1:25500/version
```

## Documentation

| Document | Audience | Contents |
| --- | --- | --- |
| [Feature & Usage Wiki (中文)](./docs/wiki/README.md) | End users & knowledge lookup | Complete guides for `/sub` parameters, protocols, `pref.toml`, external configs, profiles, matchers, rulesets, templates, and CLI generation |
| [Agent Ops & Deployment Guide](./docs/AGENT-OPS.md) | AI agents & operators | Production deployment (`systemd`, Docker, Nginx/Caddy), environment variables, security hardening, hot-reload matrix, and troubleshooting |
| [Repository Agent Rules](./AGENTS.md) | Coding agents & contributors | Project invariants, engineering constraints, and verification workflow |

## Acknowledgments & License

Licensed under the [GNU General Public License v3.0](./LICENSE) (`GPL-3.0-only`).

Derived from and grateful to the original upstream project:

- [tindy2013/subconverter](https://github.com/tindy2013/subconverter)
