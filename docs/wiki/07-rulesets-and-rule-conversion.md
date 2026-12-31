# 07 · 规则集与规则转换

> **主题**：5 种规则源类型前缀、内联规则 `[]`、展开模式（`expand=true`）与远程引用模式（`expand=false` / `classic=true` / `script=true`）、各客户端规则白名单、Sing-Box 规则聚合与上限控制  
> **关键词**：`ruleset`, `surge:`, `quanx:`, `clash-domain:`, `clash-ipcidr:`, `clash-classic:`, `[]GEOIP`, `[]FINAL`, `[]MATCH`, `expand`, `classic`, `script`, `rule-providers`, `max_allowed_rules`  
> **关联页面**：[03 HTTP API 参考](./03-http-api-reference.md) · [04 主配置文件参考](./04-configuration-reference.md) · [05 外部配置与档案](./05-external-config-and-profiles.md)

---

## 1. 规则集声明语法

规则集既可在主配置 `pref.*` 的 `[ruleset]` / `[[rulesets]]` 中定义，也可在外部配置（`&config=`）中覆盖，或在未指定外部配置时通过 URL `&ruleset=`（URL-safe Base64，`@` 分隔）内联传入。

### INI 语法

```ini
; 引用外部或本地规则文件：策略组名,[类型前缀:]路径或URL[,更新间隔秒数]
ruleset=🍎 苹果服务,rules/ACL4SSR/Clash/Apple.list
ruleset=🎯 全球直连,https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list,86400
ruleset=🌍 国外媒体,clash-domain:https://example.com/proxy_domains.yaml,86400
ruleset=🛑 全球拦截,quanx:https://example.com/reject.list,86400

; 内联单条规则：策略组名,[]规则正文
ruleset=🎯 全球直连,[]GEOIP,CN
ruleset=🐟 漏网之鱼,[]FINAL
```

### TOML 语法

```toml
[ruleset]
enabled = true
overwrite_original_rules = false
update_ruleset_on_request = false

[[rulesets]]
group = "🎯 全球直连"
ruleset = "rules/LocalAreaNetwork.list"
type = "surge-ruleset"    # 可选: surge-ruleset | quanx | clash-domain | clash-ipcidr | clash-classic
interval = 86400

[[rulesets]]
group = "🎯 全球直连"
ruleset = "[]GEOIP,CN"

[[rulesets]]
group = "🐟 漏网之鱼"
ruleset = "[]FINAL"
```

---

## 2. 5 种输入规则源前缀与内联规则

### 规则源类型前缀

| 前缀（省略默认为 `surge:`） | 适用源文件格式 | 内部规范化行为 |
| --- | --- | --- |
| `surge:` | Surge / ACL4SSR `.list` 文件（`DOMAIN-SUFFIX,example.com` 等） | 原样保留 |
| `quanx:` | Quantumult X 分流列表（`HOST-SUFFIX,example.com,Reject`、`IP6-CIDR,...`） | `HOST*` → `DOMAIN*`，`IP6-CIDR` → `IP-CIDR6`，剥离原策略名并保留 `no-resolve` |
| `clash-domain:` | Clash `payload:` YAML（`'+.example.com'`、`'.example.com'`、`'.foo.*'`、`'exact.com'`） | 自动转 `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `DOMAIN` |
| `clash-ipcidr:` | Clash `payload:` YAML（IPv4/IPv6 CIDR 列表） | 自动识别 IPv4 → `IP-CIDR`，IPv6 → `IP-CIDR6` |
| `clash-classic:` | Clash `payload:` YAML（经典规则行 `- DOMAIN-SUFFIX,example.com`） | 剥离 YAML 列表符号与引号，提取原始规则行 |

### 内联规则（`[]` 前缀）

以 `[]` 开头的规则不触发任何文件读取或 HTTP 请求，直接写入最终配置：

- `Group,[]GEOIP,CN` → 按目标格式生成 `GEOIP,CN,Group`（Sing-Box 为 `{"geoip": "cn", "outbound": "Group"}`）。
- `Group,[]FINAL` 与 `Group,[]MATCH` 自动互通：
  - 导出到 **Clash** 时自动将 `FINAL` 转为 `MATCH,Group`。
  - 导出到 **Surge / Surfboard / Loon / Quan / QuanX / Mellow** 时自动将 `MATCH` 转为 `FINAL,Group`。
  - 导出到 **Sing-Box** 时写入 `route.final = "Group"`（若无内联 `FINAL`/`MATCH`，保留基础模板原有的 `route.final` 不被清空）。
- Surge v3+ / Loon 还支持逻辑复合内联规则：`Group,[]AND,((DOMAIN-SUFFIX,a.com),(DEST-PORT,443)),Group`。

---

## 3. 展开模式 vs 远程引用模式

由 `/sub` 参数 `expand`、`classic`、`script` 与主配置 `managed_config_prefix` 共同控制：

| 组合 | Clash / Mihomo 产出 | Surge v3+ / Loon / QuanX 产出 |
| --- | --- | --- |
| **`expand=true`**（Clash 默认） | 将所有规则集全文拉取并展开写入 `rules:` | 将所有规则集全文展开写入 `[Rule]` / `[filter_local]` |
| **`expand=false`**（需配置 `managed_config_prefix`） | 生成 `rule-providers:`（按域名/IP 拆分调用 `/getruleset?type=3` 与 `type=4`；原生 Clash 规则源直链）+ `RULE-SET,<名称>,<策略组>`，自动启用 `new_name=true` | Surge v3+ 写入 `RULE-SET,<URL或/getruleset?type=1>,<组>`；QuanX 写入 `[filter_remote]`（原生 QuanX 直链，其余走 `/getruleset?type=2`）；Loon 写入 `[Remote Rule]` |
| **`expand=false&classic=true`** | 对非原生 Clash 规则集生成单个 `behavior: classical` 的 `rule-provider`（指向 `/getruleset?type=6`） | 同 `expand=false` |
| **`expand=false&script=true`** | 生成 `mode: script` + `rule-providers:` + 完整安全的 Python `script.code`（`def main(ctx, md): ...`） | 仅 Clash 生效 |

> **关键依赖**：启用 `expand=false` 时，本地规则文件与跨格式远程规则需要由客户端回调本服务器的 `/getruleset` 接口，因此**必须**把 `[managed_config].managed_config_prefix` 设为客户端实际可访问的公网/局域网地址（例如 `https://sub.example.com`）。

---

## 4. 各客户端支持的规则类型白名单

`subconverter-rs` 采用**精确逗号边界令牌匹配**（杜绝 `DOMAIN-FAKE` 误命中 `DOMAIN`），转换时仅保留目标客户端支持的规则类型，其余行自动跳过：

| 目标客户端 | 允许的规则类型 |
| --- | --- |
| **Clash / ClashR / Mihomo** | `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `GEOIP`, `SRC-PORT`, `DST-PORT`, `PROCESS-NAME`, `MATCH`, `FINAL` |
| **Surge v3+ / Loon** | `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `GEOIP`, `USER-AGENT`, `URL-REGEX`, `AND`, `OR`, `NOT`, `PROCESS-NAME`, `IN-PORT`, `DEST-PORT`, `SRC-IP`, `MATCH`, `FINAL` |
| **Surge v2 / Mellow** | 同 Surge v3+，不含 `AND`、`OR`、`NOT` |
| **Surfboard** | `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `GEOIP`, `PROCESS-NAME`, `IN-PORT`, `DEST-PORT`, `SRC-IP`, `MATCH`, `FINAL` |
| **Quantumult X** | `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `HOST`, `HOST-SUFFIX`, `HOST-KEYWORD`, `IP-CIDR`, `IP-CIDR6`（输出转为 `IP6-CIDR`）, `SRC-IP-CIDR`, `GEOIP`, `USER-AGENT`, `MATCH`, `FINAL` |
| **Quantumult** | 同 Quantumult X，**跳过 `IP-CIDR6`** |
| **Sing-Box** | `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR`, `IP-CIDR6`（归一为 `ip_cidr`）, `SRC-IP-CIDR`（归一为 `source_ip_cidr`）, `GEOIP`, `SRC-GEOIP`, `GEOSITE`, `IP-VERSION`, `INBOUND`, `PROTOCOL`, `NETWORK`, `PROCESS-NAME`, `PROCESS-PATH`, `PACKAGE-NAME`, `PORT`, `PORT-RANGE`, `SRC-PORT`, `SRC-PORT-RANGE`, `USER`, `USER-ID`, `MATCH`, `FINAL` |

### Sing-Box 规则转换细节

- 每个规则集文件内的同类规则自动聚合成单个 Sing-Box JSON 规则对象（数组形式，如 `{"domain_suffix": [...], "ip_cidr": [...], "outbound": "Proxy"}`），大幅精简规则条数。
- 自动保留大小写敏感字段（`domain_regex`、`process_name`、`process_path`、`package_name`、`user`、`inbound`）的原大小写，其余字段统一小写。
- 自动在 `route.rules` 头部注入 `{"protocol": "dns", "outbound": "dns-out"}`；当 `singbox_add_clash_modes = true` 时同时注入 `Global` / `Direct` 两条 `clash_mode` 规则。

---

## 5. 上限控制、覆盖规则与刷新机制

- **`overwrite_original_rules`**：`true` 时清空基础模板（`*_rule_base`）中原有的规则列表并写入生成的规则；`false` 时保留模板原有规则并在其后追加。
- **`max_allowed_rulesets`**：限制拉取的规则集文件数量上限（代码默认 `64`，`0` 为不限）。
- **`max_allowed_rules`**：严格限制单次展开生成的最大规则条数（代码默认 `32768`，`0` 为不限）。
- **预加载 vs 按请求刷新**：
  - `update_ruleset_on_request = false`（默认）：启动时并发拉取主配置规则集驻留内存；运行中可通过 `GET /refreshrules?token=...` 手动刷新。
  - `update_ruleset_on_request = true`：每次请求时检查缓存（有效期由 `cache_ruleset` 控制，默认 `21600` 秒）并按需更新。
  - 当外部配置（`&config=`）覆盖了规则集列表时，始终独立拉取并受 `cache_ruleset` 内存缓存保护。
