# subconverter-rs (Safe Rust)

High-performance, 100% Safe Rust (`#![forbid(unsafe_code)]`) implementation of the `subconverter` proxy subscription conversion backend.

[![Build Status](https://github.com/lwiles692/subconverter-rs/actions/workflows/build.yml/badge.svg)](https://github.com/lwiles692/subconverter-rs/actions)
[![GitHub license](https://img.shields.io/github/license/lwiles692/subconverter-rs.svg)](./LICENSE)

[Docker README](./README-docker.md) | [中文文档](./README-cn.md)

## Features

- **100% Safe Rust** (`#![forbid(unsafe_code)]` enforced in `Cargo.toml`, `src/lib.rs`, and `src/main.rs`)
- **Modern Protocols**: Shadowsocks, ShadowsocksR, VMess, **VLESS** (TCP/TLS, Reality + `xtls-rprx-vision`, WS, gRPC, HTTP, H2, KCP, QUIC), Trojan, **Snell v1–v5** (`reuse` and `obfs-opts.uri`), HTTP/HTTPS, SOCKS5, WireGuard, Hysteria, Hysteria2, and AnyTLS
- **Multi-Format Input**: URI links (`ss://`, `ssr://`, `vmess://`, `vless://`, `trojan://`, `socks://`, `hy2://`, `hysteria2://`, `anytls://`, `Netch://`, `ssd://`), SIP008/SSR/V2Ray/Xray multi-outbound JSON, Base64 subscriptions, Clash YAML, Surge/Loon INI, and Quantumult X
- **Multi-Target Output**: Clash / ClashR / Mihomo, Surge 2–6 (VLESS on Surge 6+), Surfboard, Quantumult, Quantumult X, Loon, Mellow, Sing-Box (VLESS/Snell skipped), SIP008 (`sssub`), SSD, and single-link lists (`ss`, `ssr`, `v2ray`, `trojan`, `mixed`)
- **Built-in Safety & Performance**: Scoped file I/O (`!!import:` / template includes), ReDoS protection, Struct-of-Arrays hot-column filtering, and cached SIMD regex sets

## Supported Targets

| Target | As Source | As Target | `target=` Parameter |
| --- | :---: | :---: | --- |
| Clash / ClashR / Mihomo | ✓ | ✓ | `clash`, `clashr` |
| Surge 2–6 | ✓ | ✓ | `surge&ver=2..6` |
| Surfboard | ✓ | ✓ | `surfboard` |
| Sing-Box | × | ✓ | `singbox` |
| Quantumult / Quantumult X | ✓ | ✓ | `quan`, `quanx` |
| Loon | ✓ | ✓ | `loon` |
| Mellow | × | ✓ | `mellow` |
| SS (SIP002) / SS Android / SSD | ✓ | ✓ | `ss`, `sssub`, `ssd` |
| SSR | ✓ | ✓ | `ssr` |
| V2Ray / VLESS / Xray | ✓ | ✓ | `v2ray` |
| Trojan | ✓ | ✓ | `trojan` |
| Mixed single-link list | ✓ | ✓ | `mixed` |
| Telegram HTTP / SOCKS5 links | ✓ | × | Source only |

## Project Layout

```text
.
├── Cargo.toml
├── Cargo.lock
├── Dockerfile
├── base/                 # Rulesets, templates, snippets, example configs
├── scripts/
│   ├── build_release.sh  # Release build & packaging script
│   ├── rules_config.conf
│   ├── update_rules.py   # Stdlib git ruleset updater
│   └── verify_package.py # Deployment archive verifier & smoke test
├── src/
│   ├── config/           # INI, YAML, and TOML config loaders
│   ├── generator/        # Exporters, matchers, rule conversion, templates
│   ├── model/            # Proxy, ProxyTable (SoA), groups, rulesets
│   ├── parser/           # URI, JSON, Clash, Surge/QuanX, info parsers
│   ├── server/           # Axum HTTP server, reqwest client, CLI generator
│   ├── utils/            # TriBool, Base64, URL encoding, regex, scoped I/O
│   ├── error.rs
│   ├── lib.rs
│   └── main.rs
└── tests/
    ├── fixtures/         # Static protocol & benchmark fixture payloads
    └── *_tests.rs        # Integration & property-based test suites
```

## Prebuilt Deployment Packages

Every CI run builds 8 self-contained, ready-to-deploy archives plus `SHA256SUMS.txt` (Linux builds are statically linked with musl; Windows builds link the CRT statically):

| Archive | Platform | Target Triple |
| --- | --- | --- |
| `subconverter_linux64.tar.gz` | Linux x86_64 (static musl) | `x86_64-unknown-linux-musl` |
| `subconverter_aarch64.tar.gz` | Linux ARM64 (static musl) | `aarch64-unknown-linux-musl` |
| `subconverter_armv7.tar.gz` | Linux ARMv7 (static musl) | `armv7-unknown-linux-musleabihf` |
| `subconverter_linux32.tar.gz` | Linux x86 (static musl) | `i686-unknown-linux-musl` |
| `subconverter_darwinarm.tar.gz` | macOS Apple Silicon | `aarch64-apple-darwin` |
| `subconverter_darwin64.tar.gz` | macOS Intel | `x86_64-apple-darwin` |
| `subconverter_win64.zip` | Windows x64 (static CRT) | `x86_64-pc-windows-msvc` |
| `subconverter_win32.zip` | Windows x86 (static CRT) | `i686-pc-windows-msvc` |

Each archive unpacks to a `subconverter/` directory containing the executable directly alongside `pref.example.*`, `base/`, `config/`, `profiles/`, `rules/`, and `snippets/`. On first launch it auto-copies `pref.example.toml` to `pref.toml` and starts listening on port `25500`:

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

## Quick Start

### Build & Test

```bash
# Lint, unit/integration/property tests, and doc-tests
cargo clippy --all-targets -- -D warnings
cargo test --all-targets --locked
cargo test --doc --locked

# Optimized release build (LTO, stripped)
cargo build --release --locked
```

### Package & Run

```bash
# Produces ready-to-deploy dist/subconverter/{subconverter,pref.example.*,base/,config/,profiles/,rules/,snippets/}
bash scripts/build_release.sh

# Run directly (auto-copies pref.example.toml -> pref.toml on first run)
cd dist/subconverter && ./subconverter
```

Override the reported version string at compile time if needed:

```bash
SUBCONVERTER_VERSION="v0.1.0-$(git rev-parse --short HEAD)" cargo build --release --locked
```

### HTTP Usage

```text
http://127.0.0.1:25500/sub?target=%TARGET%&url=%URL%&config=%CONFIG%
```

Join multiple subscriptions with `|` before URL-encoding `url`. For advanced parameters, rule conversion, and profile options, see [中文文档](./README-cn.md).

## License

Licensed under the [GNU General Public License v3.0](./LICENSE) (`GPL-3.0-only`). Derived from [tindy2013/subconverter](https://github.com/tindy2013/subconverter) and [lwiles692/subconverter](https://github.com/lwiles692/subconverter).
