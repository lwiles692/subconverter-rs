# 01 · 快速上手

> **主题**：核心概念、URL 编码规则、单/多订阅与节点链接转换、`/surge2clash`、主流客户端接入、Docker 快速体验  
> **关键词**：`quick start`, `/sub`, `URLEncode`, `|`, `tag:`, `/surge2clash`, `Docker`, `Clash`, `Surge`, `Sing-Box`  
> **关联页面**：[02 协议与目标矩阵](./02-protocols-and-targets.md) · [03 HTTP API 参考](./03-http-api-reference.md) · [05 外部配置与档案](./05-external-config-and-profiles.md)

---

## 1. 最简调用格式

启动 `subconverter` 后（默认监听 `http://127.0.0.1:25500`），最基础的转换地址格式如下：

```text
http://127.0.0.1:25500/sub?target=<目标类型>&url=<URL编码后的订阅或节点链接>&config=<可选外部配置URL>
```

核心三要素：

| 参数 | 必填 | 说明 | 示例 |
| --- | :---: | --- | --- |
| `target` | 是 | 输出配置格式，详见 [02 协议与目标矩阵](./02-protocols-and-targets.md) | `clash`、`surge&ver=6`、`singbox`、`quanx`、`loon`、`auto` |
| `url` | 是* | 原始订阅链接或单个节点分享链接，**必须经过 URLEncode**（若主配置已设置 `default_url` 且请求已授权则可省略） | `https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dabc` |
| `config` | 否 | 外部配置文件（定义规则集、策略组、基础模板），**必须经过 URLEncode**；省略时使用 `pref.*` 中的默认设置 | `config%2FACL4SSR_Online.ini` |

### 为什么必须对 `url` 做 URLEncode？

原始订阅链接通常包含 `?`、`&`、`=`、`#`、`/` 等 URL 保留字符。若不编码直接拼接到 `/sub?target=clash&url=...` 中，HTTP 服务器会把订阅链接自带的 `&xxx=yyy` 误判为 `/sub` 的查询参数，导致订阅地址被截断。

> **快捷提示**：使用配置档案（`/getprofile`）时，写入 `profiles/*.ini` 文件中的参数**不需要**做 URLEncode，详见 [05 外部配置与配置档案](./05-external-config-and-profiles.md)。

---

## 2. 合并多份订阅与节点链接

### 场景 A：转换单份订阅（例如机场链接 → Clash）

1. 原始订阅：`https://example.com/subscribe/ABCDE?flag=v2ray`
2. 进行 URLEncode：`https%3A%2F%2Fexample.com%2Fsubscribe%2FABCDE%3Fflag%3Dv2ray`
3. 拼接请求地址：

```text
http://127.0.0.1:25500/sub?target=clash&url=https%3A%2F%2Fexample.com%2Fsubscribe%2FABCDE%3Fflag%3Dv2ray
```

### 场景 B：合并多份订阅（使用 `|` 分隔后再编码）

先将多条订阅用英文竖线 `|` 连接，**再对整段字符串做 URLEncode**（`|` 编码后为 `%7C`）：

1. 拼接原串：
   `https://sub-a.example.com/link1|https://sub-b.example.com/link2`
2. URLEncode 后填入 `url=`：

```text
http://127.0.0.1:25500/sub?target=clash&url=https%3A%2F%2Fsub-a.example.com%2Flink1%7Chttps%3A%2F%2Fsub-b.example.com%2Flink2
```

### 场景 C：为不同订阅打上分组标签（`tag:` 前缀）

在任意单条订阅前加上 `tag:<自定义组名>,`，即可强制该订阅下所有节点的 `group` 字段为 `<自定义组名>`，后续可在策略组或重命名规则中通过 `!!GROUP=<自定义组名>` 精准筛选：

```text
# 编码前：
tag:AirportA,https://sub-a.example.com/link|tag:AirportB,https://sub-b.example.com/link
```

### 场景 D：直接转换自建单节点分享链接

支持直接传入 `ss://`、`ssr://`、`vmess://`、`vless://`、`trojan://`、`hy2://`、`hysteria2://`、`anytls://`、`socks://`、`tg://` 等单节点链接（多条同样先用 `|` 拼接再 URLEncode）：

```bash
# 示例：将一条 VLESS Reality 链接直接转为 Clash YAML（curl 验证）
curl "http://127.0.0.1:25500/sub?target=clash&url=vless%3A%2F%2F11111111-2222-3333-4444-555555555555%401.2.3.4%3A443%3Fsecurity%3Dtls%26sni%3Dexample.com%23MyVLESS"
```

### 场景 E：使用 `data:` URI 内联传入节点（零外网拉取）

当不想暴露订阅托管服务器时，可将节点列表封装为 `data:text/plain;base64,<base64内容>` 或 `data:text/plain,<内容>` 作为 `url=` 值传入（同样先 URLEncode）。

---

## 3. 使用内置 ACL4SSR 等预设配置

发行包在 `config/` 目录下内置了全套常用外部配置（如 `config/ACL4SSR_Online.ini`、`config/ACL4SSR_Online_Full.ini`、`config/ACL4SSR_Mini.ini` 等）。只需通过 `config=` 参数指定即可生效：

```text
# 使用内置本地预设（离线规则，无需访问 GitHub）
http://127.0.0.1:25500/sub?target=clash&config=config%2FACL4SSR.ini&url=<URL编码后的订阅>

# 使用远程外部配置 URL
http://127.0.0.1:25500/sub?target=clash&config=https%3A%2F%2Fraw.githubusercontent.com%2FACL4SSR%2FACL4SSR%2Fmaster%2FClash%2Fconfig%2FACL4SSR_Online.ini&url=<URL编码后的订阅>
```

> 完整的内置预设清单与选型建议见 [05 外部配置与配置档案](./05-external-config-and-profiles.md#3-内置-acl4ssr-预设清单baseconfig)。

---

## 4. 一键转换 Surge 订阅到 Clash（`/surge2clash`）

如果你已有现成的 Surge 托管配置，想直接保留其原有策略组与规则并转换为 Clash 配置，可使用 `/surge2clash`：

```text
http://127.0.0.1:25500/surge2clash?link=https://example.com/your-surge.conf
```

- `/surge2clash` 会读取 Surge 配置中的 `[Proxy]`、`[Proxy Group]`（含 `policy-path=` 外部节点列表）和 `[Rule]`（自动展开 `RULE-SET,`），输出可直接使用的 Clash YAML。
- 若原始链接本身包含 `&`，仍建议进行 URLEncode 以避免参数被拆分。

---

## 5. 各主流客户端推荐参数速查

| 客户端 | 推荐 `target` 与常用附加参数 | 说明 |
| --- | --- | --- |
| **Clash / Mihomo / Clash Verge** | `target=clash&new_name=true` | 推荐使用 `new_name=true` 输出标准 `proxies`/`proxy-groups`/`rules` 与 `ws-opts` |
| **Surge 4 / 5** | `target=surge&ver=4`（或 `ver=5`） | 支持 SS、VMess、Trojan、Snell v1–v6、WireGuard、Hysteria2、AnyTLS |
| **Surge 6+** | `target=surge&ver=6` | 额外支持 **VLESS**（含 Reality、Vision、WS、HTTPUpgrade、gRPC） |
| **Sing-Box** | `target=singbox` | 输出完整 JSON（支持 Snell v4/v5→4/v6）；**注意**：VLESS 与 Snell v1–v3 节点会被跳过 |
| **Quantumult X** | `target=quanx`（节点列表加 `&list=true`） | 完整配置含 `[server_local]`/`[policy]`/`[filter_local]`；仅作节点源时加 `list=true` |
| **Loon** | `target=loon`（节点列表加 `&list=true`） | 支持 SS/SSR/VMess/Trojan/WireGuard/Hysteria2/AnyTLS |
| **Surfboard** | `target=surfboard` | 兼容 Surge 语法，支持 `#!MANAGED-CONFIG` 自动更新头 |
| **Shadowrocket** | `target=mixed`（或 `ss` / `ssr` / `v2ray`） | 输出 Base64 编码的混合单链接列表（含 SS/SSR/VMess/VLESS/Trojan） |
| **多客户端共用一条链接** | `target=auto` | 根据客户端请求头中的 `User-Agent` 自动判断目标格式 |

---

## 6. Docker 快速体验

本地构建并启动容器（容器内配置与规则目录位于 `/base`）：

```bash
# 1. 本地构建镜像
docker build -t subconverter:latest .

# 2. 启动服务（映射到本机 25500 端口）
docker run -d --name subconverter --restart=always -p 25500:25500 subconverter:latest

# 3. 验证服务健康
curl http://127.0.0.1:25500/version
```

使用 Docker Compose 挂载自定义配置：

```yaml
services:
  subconverter:
    build: .
    container_name: subconverter
    ports:
      - "25500:25500"
    volumes:
      - ./my-pref.toml:/base/pref.toml:ro
    restart: always
```

> 生产环境部署（`systemd`、Nginx/Caddy 反代、公网安全加固、`API_MODE`、`API_TOKEN` 等）请参阅 [docs/AGENT-OPS.md](../AGENT-OPS.md)。
