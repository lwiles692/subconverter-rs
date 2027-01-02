# 02 · 协议与目标客户端矩阵

> **主题**：16 种输出目标、13 种代理协议的输入/输出支持全表、VLESS on Surge 6 规范、Sing-Box 行为说明、全部输入源格式、`target=auto` 完整 UA 匹配表  
> **关键词**：`target`, `VLESS`, `Reality`, `xtls-rprx-vision`, `Snell`, `Surge 6`, `Sing-Box`, `Hysteria2`, `AnyTLS`, `WireGuard`, `SIP008`, `SSD`, `auto`, `User-Agent`  
> **关联页面**：[01 快速上手](./01-quick-start.md) · [03 HTTP API 参考](./03-http-api-reference.md) · [06 节点筛选与策略组](./06-node-matching-and-groups.md)

---

## 1. 输出目标（`target=`）总览

`subconverter-rs` 将全部 16 个输出目标分为两类：**完整配置目标**（支持基础模板、策略组、规则生成及 `list=true` 节点列表模式）和**简洁订阅目标**（仅输出节点，跳过策略组与规则生成）。

| `target` 值 | 目标分类 | 说明 | 支持 `list=true` 节点列表模式 |
| --- | --- | --- | :---: |
| `clash` | 完整配置 | Clash / Mihomo YAML；配合 `new_name=true` 使用新字段名 | ✓（仅输出 `proxies:`） |
| `clashr` | 完整配置 | ClashR YAML（SSR 使用 `protocolparam`/`obfsparam`） | ✓（仅输出 `proxies:`） |
| `surge` | 完整配置 | 配合 `&ver=2..6`（省略 `ver` 时**默认为 `3`**） | ✓（输出 Surge Node List） |
| `surfboard` | 完整配置 | Surfboard 配置（内部按 `surge_ver = -3` 渲染） | × |
| `singbox` | 完整配置 | Sing-Box JSON 配置（含 `outbounds` 与 `route`） | ✓（仅输出节点 `outbounds`） |
| `quan` | 完整配置 | Quantumult INI（Base64 `[POLICY]`） | ✓（Base64 URI 列表） |
| `quanx` | 完整配置 | Quantumult X INI（`[server_local]`/`[policy]`/`[filter_local]`） | ✓（纯文本节点行） |
| `loon` | 完整配置 | Loon INI（`[Proxy]`/`[Proxy Group]`/`[Rule]`） | ✓（纯文本节点行） |
| `mellow` | 完整配置 | Mellow INI（`[Endpoint]`/`[EndpointGroup]`/`[RoutingRule]`） | × |
| `ss` | 简洁订阅 | SIP002 `ss://` 列表（默认 Base64 编码） | ✓（输出未编码明文 URI） |
| `ssr` | 简洁订阅 | `ssr://` 列表（默认 Base64 编码） | ✓（输出未编码明文 URI） |
| `v2ray` | 简洁订阅 | `vmess://` 与 **`vless://`** 列表（默认 Base64 编码） | ✓（输出未编码明文 URI） |
| `trojan` | 简洁订阅 | `trojan://` 列表（默认 Base64 编码） | ✓（输出未编码明文 URI） |
| `mixed` | 简洁订阅 | 混合单链接（`ss`/`ssr`/`vmess`/`vless`/`trojan`，默认 Base64） | ✓（输出未编码明文 URI） |
| `sssub` | 简洁订阅 | Shadowsocks Android / SIP008 JSON 数组（支持 `sssub_rule_base`） | × |
| `ssd` | 简洁订阅 | `ssd://` Base64 JSON（内嵌流量/到期信息） | × |
| `auto` | 动态路由 | 根据请求头 `User-Agent` 自动解析为上述某一种目标 | 随目标而定 |

> **内置路径别名**：默认 `pref.example.toml` 为上述目标配置了快捷路径别名，例如 `/clash` → `/sub?target=clash`、`/surge` → `/sub?target=surge`、`/singbox` → `/sub?target=singbox` 等。

---

## 2. 协议 × 输出目标兼容矩阵

下表逐项核对自 `src/generator/` 各目标导出器源码：

| 协议 (`!!TYPE=`) | Clash / Mihomo | Surge 2–3 | Surge 4–5 | Surge 6+ | Surfboard | Sing-Box | QuanX | Quan | Loon | Mellow | `v2ray` / `mixed` 等单链接 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Shadowsocks** (`SS`) | ✓ | ✓<sup>1</sup> | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓<sup>2</sup> | `ss`, `ssr`<sup>3</sup>, `sssub`, `ssd`, `mixed` |
| **ShadowsocksR** (`SSR`) | ✓ | ✓<sup>4</sup> | ✓<sup>4</sup> | ✓<sup>4</sup> | × | ✓ | ✓ | ✓ | ✓ | × | `ssr`, `ss`<sup>5</sup>, `sssub`<sup>5</sup>, `ssd`<sup>5</sup>, `mixed` |
| **VMess** (`VMESS`) | ✓ | × | ✓<sup>6</sup> | ✓<sup>6</sup> | ✓<sup>6</sup> | ✓ | ✓ | ✓ | ✓<sup>6</sup> | ✓ | `v2ray`, `mixed` |
| **VLESS** (`VLESS`) | ✓<sup>7</sup> | × | × | **✓**<sup>8</sup> | × | **×** | × | × | × | × | `v2ray`, `mixed` |
| **Trojan** (`TROJAN`) | ✓ | × | ✓ | ✓ | ✓ | ✓ | ✓ | × | ✓ | × | `trojan`, `mixed` |
| **Snell v1–v6** (`SNELL`) | ✓<sup>9</sup> | ✓<sup>9</sup> | ✓<sup>9</sup> | ✓<sup>9</sup> | ✓<sup>9</sup> | **✓**<sup>9</sup> | × | × | × | × | × |
| **HTTP** (`HTTP`) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | × |
| **HTTPS** (`HTTPS`) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | × | × |
| **SOCKS5** (`SOCKS5`) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | × |
| **WireGuard** (`WIREGUARD`) | ✓ | × | ✓ | ✓ | ✓ | ✓ | × | × | ✓ | × | × |
| **Hysteria v1** (`HYSTERIA`) | ✓ | × | × | × | × | ✓ | × | × | × | × | × |
| **Hysteria2** (`HYSTERIA2`) | ✓ | × | ✓ | ✓ | × | ✓ | × | × | ✓ | × | × |
| **AnyTLS** (`ANYTLS`) | ✓ | × | ✓ | ✓ | ✓ | ✓ | ✓ | × | ✓ | × | × |

**矩阵脚注**：
1. Surge 2 的 Shadowsocks 导出为 `custom, ..., SSEncrypt.module` 格式；Surge 3+ / Surfboard 导出原生 `ss,` 格式；仅支持 `simple-obfs` / `obfs-local` 插件。
2. Mellow 仅导出无插件的 Shadowsocks 节点。
3. SS 节点仅在加密方式属于 SSR 支持列表且无插件时，才会作为 `origin`/`plain` 兼容导出到 `ssr`。
4. Surge 导出 SSR 需在 `[surge_external_proxy]` 中配置非空 `surge_ssr_path`（作为 `external` 代理导出）。
5. SSR 节点仅在 `protocol=origin` 且 `obfs=plain` 且加密方式为标准 SS 算法时，才兼容导出到 `ss` / `sssub` / `ssd`。
6. Surge / Surfboard / Loon 的 VMess 仅支持 `tcp` 与 `ws` 传输层；其他传输层（如 `grpc`/`h2`/`kcp`）会被跳过。
7. Clash / Mihomo 的 VLESS 支持 `tcp`、`ws`、`httpupgrade`（通过 `network: ws` + `ws-opts.v2ray-http-upgrade: true` 表示，解析同时兼容 `network: httpupgrade`）、`grpc`、`http`、`h2` 传输层，以及 `reality-opts`（`public-key`/`short-id`）、`flow`、`servername`、`client-fingerprint`（导出时自动将 Surge 6 指纹名转换为 uTLS 名称：`chromium-155` → `chrome`、`apple-26` → `safari`、`auto` → `chrome`、`none` → TLS 省略 / Reality 回退 `chrome`）。
8. Surge 6+ VLESS 详细约束见下方 [第 4 节](#4-vless-on-surge-6-专项规范)。
9. Snell 支持 v1–v6（详情见下方 [Snell v6 专项规范](#41-snell-v6-专项规范)）；Surge 导出器不对 Snell v6 做 `ver` 下限拦截（实际客户端需 Surge iOS 5.20.0+ / Mac 6.7.0+）；Surfboard 官方支持 v1–v6；Clash 中纯数字 `psk`/`userkey` 自动加引号，v3–v6 允许输出 `udp: true`；Sing-Box 支持 `v4`（`v5` 映射为 `4`）与 `v6`，跳过 v1–v3 与 v4 `tls` 混淆。

---

## 3. 输入源格式支持全表

`subconverter-rs` 自动识别输入内容格式，支持以下所有输入源：

| 输入格式 | 支持的协议与说明 |
| --- | --- |
| **URI 分享链接** | `ss://`、`ssr://`、`vmess://`、`vmess1://`、`vless://`、`trojan://`、`snell://`、`socks://`、`hysteria2://`、`hy2://`、`anytls://`、`Netch://`、`http://`、`https://` |
| **Telegram 代理链接** | `tg://socks?...`、`https://t.me/socks?...`、`tg://http?...`、`https://t.me/http?...`（支持附加 `&remarks=` 与 `&group=`，需 URLEncode） |
| **Base64 订阅** | 标准 Base64 或 URL-safe Base64 编码的多行 URI / Surge / QuanX 文本 |
| **Clash / Mihomo YAML** | 支持 `proxies:` 及旧版 `Proxy:`；可解析全部 12 种节点类型（`ss`, `ssr`, `vmess`, `vless`, `trojan`, `snell`, `http`[含 `tls`], `socks5`, `wireguard`, `hysteria`, `hysteria2`, `anytls`）；所有协议均以 `fast-open` 为准，缺省时回退读取 `tfo` 别名 |
| **Surge / Surfboard / Loon INI** | `[Proxy]`（及配套 `[WireGuard <name>]` 节），支持 `ss`、`custom`、`socks5`、`vmess`、`vless`、`http`、`trojan`、`snell`、`wireguard`、`anytls` |
| **Quantumult X** | 支持 `shadowsocks`（SS/SSR）、`vmess`、`trojan`、`http`、`anytls` 行 |
| **结构化 JSON** | SIP008 / SS-libev（含 `"version"`）、SSR 配置（含 `"serverSubscribes"` 或 `"local_address"`+`"local_port"`）、V2RayN / Xray 多 `outbounds` JSON（含 `"uiItem"` 或 `"vnext"`，同时解析 VMess 与 VLESS；VLESS 支持 `httpupgrade`（`httpupgradeSettings`）及 `tlsSettings`/`xtlsSettings` 的 `allowInsecure`）、SS-Android（`"proxy_apps"`）、SSTap（`"idInUse"`）、Netch（`"ModeFileNameType"`） |
| **SSD 订阅** | `ssd://` Base64 JSON（同时自动解析流量与到期信息） |
| **Surge 安装链接** | `surge:///install-config?url=...`（自动解包提取真实订阅 URL） |
| **内联 `data:` URI** | `data:[<mediatype>][;base64],<payload>`，零网络 I/O |
| **特殊占位节点** | `nullnode`（写入一个空占位节点） |

### VLESS URI (`vless://`) 支持的查询参数

```text
vless://<uuid>@<host>:<port>?type=<net>&security=<none|tls|reality>&flow=<flow>&sni=<sni>&fp=<fp>&pbk=<public_key>&sid=<short_id>&host=<host>&path=<path>&serviceName=<grpc_svc>&headerType=<hdr>&quicSecurity=<sec>&key=<key>&allowInsecure=<0|1>#<remark>
```

- 支持 IPv6 地址（`[::1]:443`）、`allowInsecure` 或 `insecure` 别名。
- 支持传输协议 `type=`：`tcp`（默认）、`ws`、`httpupgrade`、`http`、`h2`、`grpc`、`kcp`、`quic`。

### Snell URI (`snell://`) 支持的查询参数（仅输入解析）

```text
snell://<percent-encoded-psk>@<host>:<port>?version=<1-6>&mode=<default|unshaped|unsafe-raw>&reuse=<true|false>&userkey=<id>&obfs=<http|tls>&obfs-host=<host>&obfs-uri=<uri>&udp=<0|1>&tfo=<0|1>&allowInsecure=<0|1>&group=<group>#<remark>
```

- 省略 `version` 时按 Potatso 规范默认为 `4`；显式非数字或 `0` 的 `version` 会被拒绝；`psk`、`userkey`、`obfs-host`、`obfs-uri` 按 RFC 3986 百分号解码（保留未转义 `+`，不当作空格）。
- 支持 IPv6 地址（`[::1]:6160`）、`obfs_host`/`obfs_uri`、`udp-relay`、`insecure` 别名。
- `snell://` 仅作为输入格式解析，不在 `mixed` / 单链接目标中导出。

### Surge/Surfboard `[Proxy]` 行的引号解析（全部协议）

- 以 `key="value"` 或整项 `"value"` 形式双引号包裹的值可包含逗号、`=` 与首尾空白，支持 `\"` / `\\` 转义；解析后自动去除引号。
- 仅当整个值是一对完整引号时才去引号（如 `"ab"cd"` 原样保留）；未闭合的引号不会吞并后续字段，而是回退为按逗号切分。
- `underlying-proxy` 对所有协议均会解析（与导出器对所有协议输出并按需加引号保持对称）。

---

## 4. VLESS on Surge 6 专项规范

当使用 `target=surge&ver=6` 导出 VLESS 节点时，`subconverter-rs` 严格遵循 Surge 6 官方规范过滤不合法组合：

1. **版本门限**：必须 `ver >= 6`（省略 `ver` 默认 `ver=3`，会跳过所有 VLESS 节点）。
2. **传输层允许值**：空 / `tcp` / `raw`、`ws`、`httpupgrade`、`grpc`；`kcp`、`quic`、`http`、`h2` 会被跳过。
3. **传输层与安全层组合限制**：
   - `ws` 与 `httpupgrade` **禁止**叠加 Reality（含 `pbk` 的节点会被跳过）。
   - `grpc` **必须**启用 TLS 或 Reality（明文 gRPC 会被跳过）。
4. **流控（`flow`）限制**：
   - 仅允许空 / `none`，或在 `tcp`/`raw` 且开启 TLS/Reality 时允许 `xtls-rprx-vision` / `xtls-rprx-vision-udp443`。其他 `flow` 值会被跳过。
5. **客户端指纹（`client-fingerprint`）自动映射**：
   Surge 6 仅接受 4 个枚举值，常见 uTLS 指纹会自动映射，无法识别的值将被省略：

| 输入指纹（`fp` / `client-fingerprint`） | Surge 6 输出值 |
| --- | --- |
| `chrome*`、`chromium*`、`edge*`、`android*`、`360*`、`qq*`、`chromium-155` | `chromium-155` |
| `safari*`、`ios*`、`apple-26` | `apple-26` |
| `firefox*`、`golang*`、`random*`、`auto` | `auto` |
| `none` | `none` |
| 其他未知字符串 | *省略该字段* |

6. **证书校验**：Reality 模式下不输出 `skip-cert-verify`；仅普通 TLS 模式才按三态标志输出。

### 4.1 Snell v6 专项规范

1. **PSK 要求**：`version=6` 要求 `psk` 长度在 **12–255 UTF-8 字节**之间，且为单行（禁止 `\r`/`\n`）；Surge/Surfboard 输出时若包含逗号、引号、空白或注释符会自动双引号转义（`underlying-proxy` 含逗号/引号时同样自动加引号）。
2. **传输模式（`mode`）**：仅 `version=6` 允许，合法值为 `default`、`unshaped`、`unsafe-raw`（输入不区分大小写，输出统一小写）；显式非法值会跳过节点，低版本（`1–5`）不会输出 `mode`。
3. **禁用旧版混淆**：`version=6` 不支持 `obfs`/`obfs-host`/`obfs-uri`/`obfs-opts`（显式 `obfs=none` 或 `off` 视为关闭混淆并忽略）；携带有效混淆参数的 v6 节点会被跳过。Mihomo 允许 v6 搭配 `shadow-tls`/`restls`/`jls` 混淆插件，但本项目节点模型无法承载这些插件的密码、版本、ALPN 等参数，且 Surge / Sing-Box 均不支持 v6 混淆，因此这类 v6 节点同样会被跳过。
4. **连接复用（`reuse`）与 `userkey`**：
   - `reuse`：Surge、Clash/Mihomo/Stash 与 Sing-Box 均输出；Surfboard 按官方规范省略 `reuse`（及 v1–v5 的 `obfs-uri`）。
   - `userkey`（上限 255 UTF-8 字节，单行）：Clash/Mihomo/Stash 仅在 `v6` 输出（纯数字自动加引号）；Sing-Box 在 `v4`/`v6` 均可输出；Surge/Surfboard 省略。
5. **UDP 支持**：Clash/Mihomo/Stash 在 `v3–v6` 允许输出 `udp: true`，在 `v1–v2` 省略。
6. **Surfboard**：按 [Surfboard 官方文档](https://getsurfboard.com/docs/profile-format/proxy/external-proxy/snell/)，Surfboard 支持 Snell v1–v6（需移动端 2.38.0+ / TV 1.3.0+）及 v6 `mode`，因此 `target=surfboard` 正常导出 v6 节点（输出 `version=6` 与 `mode`，省略 `reuse`、`userkey` 与自定义 `obfs-uri`）。
7. **版本号解析**：所有输入格式（URI、Surge/Surfboard、Clash/Mihomo、Netch）中显式给出但不合法的 `version`（`0`、负数、小数、非数字或超出范围）会在解析阶段直接丢弃该节点；省略 `version` 时 `snell://` 默认为 `4`，其他格式交由客户端默认值处理（导出时不输出 `version`）。

---

## 5. Sing-Box 输出专项说明

- **协议支持**：导出 `shadowsocks`、`shadowsocksr`、`vmess`、`trojan`、`snell`（`v4`/`v5`→`4` 与 `v6`）、`wireguard`、`hysteria`、`hysteria2`、`http`、`socks`（v5）、`anytls`。
- **明确跳过**：`VLESS` 以及 Snell `v1–v3`、Snell v4 `obfs=tls` 与不合法的 Snell v6 节点会被跳过。
- **Snell 映射规则**：`v5` 映射为 `version: 4`（支持 `obfs_mode: "http"` 与 `obfs_host`）；`v6` 输出 `version: 6`、`psk`、可选 `userkey`/`reuse`/`mode`（不输出旧版混淆字段）；显式禁用 UDP 时输出 `"network": "tcp"`。
- **内置出站与 Clash 模式**：非 `list=true` 模式下，自动注入 `DIRECT`、`REJECT`、`dns-out`；当 `singbox_add_clash_modes = true`（默认）时，还会自动追加 `GLOBAL` 选择组以及 `clash_mode: Global/Direct` 路由规则。
- **AnyTLS 修正**：正确输出 Sing-Box 出站所需的 `password` 字段（修复了原版 C++ 错误输出入站 `users` 的问题）。
- **速率与端口跳跃**：保留 Hysteria/Hysteria2 的 `up_mbps`/`down_mbps`、`server_ports`（单端口自动格式化为 `p:p`）及 `hop_interval`（秒数自动转为 `1h2m3s` 短格式）。

---

## 6. `target=auto` 完整 `User-Agent` 匹配表

当 `target=auto` 时，按以下顺序进行**前缀匹配**（提取自 `src/server/endpoints_sub/ua_and_params.rs`），首个命中即生效；若未匹配到任何条目则返回 `400 Invalid target!`：

| 优先级 | `User-Agent` 前缀 | 版本条件 | 解析目标 | `new_name` | Surge `ver` |
| :---: | --- | --- | --- | :---: | :---: |
| 1 | `ClashForAndroid` | `/([0-9.]+)` ≥ `2.0` | `clash` | `true` | — |
| 2 | `ClashForAndroid` | `/([0-9.]+)R` | `clashr` | `false` | — |
| 3 | `ClashForAndroid` | 任意 | `clash` | `false` | — |
| 4 | `ClashforWindows` | `/([0-9.]+)` ≥ `0.11` | `clash` | `true` | — |
| 5 | `ClashforWindows` | 任意 | `clash` | `false` | — |
| 6 | `clash-verge` | 任意 | `clash` | `true` | — |
| 7 | `ClashX Pro` | 任意 | `clash` | `true` | — |
| 8 | `ClashX` | `/([0-9.]+)` ≥ `0.13` | `clash` | `true` | — |
| 9 | `Clash` | 任意 | `clash` | `true` | — |
| 10 | `Kitsunebi` | 任意 | `v2ray` | 未变 | — |
| 11 | `Loon` | 任意 | `loon` | 未变 | — |
| 12 | `Pharos` | 任意 | `mixed` | 未变 | — |
| 13 | `Potatso` | 任意 | `mixed` | 未变 | — |
| 14 | `Quantumult%20X` | 任意 | `quanx` | 未变 | — |
| 15 | `Quantumult` | 任意 | `quan` | 未变 | — |
| 16 | `Qv2ray` | 任意 | `v2ray` | 未变 | — |
| 17 | `Shadowrocket` | 任意 | `mixed` | 未变 | — |
| 18 | `Surfboard` | 任意 | `surfboard` | 未变 | — |
| 19 | `Surge` | `/([0-9.]+).*x86` ≥ `906` | `surge` | `false` | `4` |
| 20 | `Surge` | `/([0-9.]+).*x86` ≥ `368` | `surge` | `false` | `3` |
| 21 | `Surge` | `/([0-9.]+)` ≥ `1419` | `surge` | `false` | `4` |
| 22 | `Surge` | `/([0-9.]+)` ≥ `900` | `surge` | `false` | `3` |
| 23 | `Surge` | 任意 | `surge` | `false` | `2` |
| 24 | `Trojan-Qt5` | 任意 | `trojan` | 未变 | — |
| 25 | `V2rayU` | 任意 | `v2ray` | 未变 | — |
| 26 | `V2RayX` | 任意 | `v2ray` | 未变 | — |

> 如需导出 Surge 6（启用 VLESS）或 Sing-Box，建议显式传递 `target=surge&ver=6` 或 `target=singbox`，而非依赖 `target=auto`。
