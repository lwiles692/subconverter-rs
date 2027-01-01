# subconverter-rs

高性能、内存安全、零运行依赖的代理订阅转换后端，支持在 Clash、Surge、Sing-Box、Quantumult X、Loon 等主流客户端配置格式之间自由转换。

[![Build Status](https://github.com/lwiles692/subconverter-rs/actions/workflows/build.yml/badge.svg)](https://github.com/lwiles692/subconverter-rs/actions)
[![GitHub Release](https://img.shields.io/github/v/release/lwiles692/subconverter-rs)](https://github.com/lwiles692/subconverter-rs/releases)
[![License: GPL v3](https://img.shields.io/github/license/lwiles692/subconverter-rs.svg)](./LICENSE)

[English](./README-en.md) · [功能与用法 Wiki](./docs/wiki/README.md) · [Agent 部署运维手册](./docs/AGENT-OPS.md) · [Releases 下载](https://github.com/lwiles692/subconverter-rs/releases)

## 核心特性

- **平滑兼容**：兼容经典 `subconverter` 的订阅链接、外部配置（内置 ACL4SSR 系列预设）、配置档案、模板语法与 `/sub` 接口参数。
- **现代协议支持**：Shadowsocks、ShadowsocksR、VMess、**VLESS**（TCP/TLS、Reality + `xtls-rprx-vision`、WS、HTTPUpgrade、gRPC、HTTP、H2、KCP、QUIC）、Trojan、**Snell v1–v6**（支持 `mode`、`userkey`、`reuse` 与 `obfs-opts.uri`）、HTTP/HTTPS、SOCKS5、WireGuard、Hysteria、Hysteria2 与 AnyTLS。
- **开箱即用**：提供 Linux、macOS、Windows 全平台独立压缩包，内置规则集、模板与示例配置，解压即运行，无需额外环境依赖。
- **默认更安全**：内置路径越界防护、恶意正则防护与 HTTPS 证书校验，降低公网部署风险。

## 支持的客户端与格式

| 客户端 / 格式 | 作为输入源 | 作为输出目标 | `target` 参数 |
| --- | :---: | :---: | --- |
| Clash / ClashR / Mihomo | ✓ | ✓ | `clash`、`clashr` |
| Surge 2–6（Surge 6+ 支持 VLESS） | ✓ | ✓ | `surge&ver=2` .. `6` |
| Surfboard | ✓ | ✓ | `surfboard` |
| Sing-Box | × | ✓ | `singbox` |
| Quantumult / Quantumult X | ✓ | ✓ | `quan`、`quanx` |
| Loon | ✓ | ✓ | `loon` |
| Mellow | × | ✓ | `mellow` |
| Shadowsocks（SIP002 / SIP008 / SSD） | ✓ | ✓ | `ss`、`sssub`、`ssd` |
| ShadowsocksR | ✓ | ✓ | `ssr` |
| V2Ray / VLESS / Xray | ✓ | ✓ | `v2ray` |
| Trojan | ✓ | ✓ | `trojan` |
| 混合单链接订阅 | ✓ | ✓ | `mixed` |
| 按客户端 `User-Agent` 自动识别 | × | ✓ | `auto` |
| Telegram HTTP / SOCKS5 代理链接 | ✓ | × | 仅输入 |

> 各协议在不同目标客户端中的详细支持情况，请参阅 [协议与目标兼容矩阵](./docs/wiki/02-protocols-and-targets.md)。

## 快速上手

### 方式一：下载预编译包（推荐）

前往 [GitHub Releases](https://github.com/lwiles692/subconverter-rs/releases) 下载对应平台压缩包（提供 `linux64`、`aarch64`、`armv7`、`linux32`、`darwinarm`、`darwin64`、`win64`、`win32`）：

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

首次启动时会自动从 `pref.example.toml` 生成 `pref.toml`，并在 `25500` 端口提供 HTTP 服务。

### 方式二：Docker 运行

```bash
docker build -t subconverter:latest .
docker run -d --name subconverter --restart=always -p 25500:25500 subconverter:latest
```

### 转换第一条订阅

将原始订阅地址进行 URL 编码（合并多条订阅时先用 `|` 拼接再编码），填入 `/sub` 接口即可使用：

```text
http://127.0.0.1:25500/sub?target=clash&url=<URL编码后的订阅链接>
```

确认服务正常启动：

```bash
curl http://127.0.0.1:25500/version
```

## 文档导航

| 文档 | 适用对象 | 内容说明 |
| --- | --- | --- |
| [功能与用法 Wiki](./docs/wiki/README.md) | 终端用户 / 知识检索 | 详尽的 `/sub` 参数、协议矩阵、主配置、外部配置、配置档案、节点筛选与策略组、规则转换、模板系统、离线生成及与原版 C++ 的差异说明 |
| [Agent 部署运维手册](./docs/AGENT-OPS.md) | AI Agent / 运维人员 | 生产部署剧本（`systemd`、Docker、Nginx/Caddy）、环境变量、安全加固、热重载矩阵与故障排查树 |
| [仓库 Agent 规则](./AGENTS.md) | 编码 Agent / 贡献者 | 项目不变量、协作约束与验证流程 |

## 致谢与开源协议

本项目基于 [GNU General Public License v3.0](./LICENSE)（`GPL-3.0-only`）开源，衍生自并衷心感谢原作者仓库：

- [tindy2013/subconverter](https://github.com/tindy2013/subconverter)
