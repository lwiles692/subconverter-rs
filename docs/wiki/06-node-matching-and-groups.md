# 06 · 节点筛选、重命名、Emoji 与策略组

> **主题**：双层正则引擎与 ReDoS 防护、全套 `!!` 高级匹配器、范围表达式、过滤/重命名/Emoji/排序流水线、7 种策略组语法与各客户端导出映射  
> **关键词**：`include`, `exclude`, `rename`, `emoji`, `!!GROUP=`, `!!GROUPID=`, `!!INSERT=`, `!!TYPE=`, `!!PORT=`, `!!SERVER=`, `!!PROVIDER=`, `match_range`, `select`, `url-test`, `fallback`, `load-balance`, `relay`, `ssid`, `smart`  
> **关联页面**：[04 主配置文件参考](./04-configuration-reference.md) · [05 外部配置与档案](./05-external-config-and-profiles.md) · [07 规则集与规则转换](./07-rulesets-and-rule-conversion.md)

---

## 1. 正则引擎特性与 ReDoS 防护

- **标准正则 + 环视支持**：常规正则自动走线性时间执行引擎；包含前后行断言（如 `(?<!North\s)`、`(?<=美)`、`^(?!.*香港)`）与反向引用的正则自动支持并带预过滤加速。
- **反向引用写法**：在重命名替换文本中，**同时支持** `\1`、`\2`（PCRE/经典写法）与 `$1`、`$2` / `${1}`（Rust 写法），程序会自动规范化处理。
- **ReDoS 黑名单**：在 `/sub` URL 查询参数 `include` / `exclude` 中，命中灾难性回溯黑名单（`(.*)*`、`(.+)+`、`(a+)+`）的请求将被直接拒绝并返回 `400 Invalid request!`。

---

## 2. 高级匹配器语法（`!!`）

在 `include_remarks`、`exclude_remarks`、`rename_node`、`emoji` 以及策略组节点筛选规则中，除直接写匹配节点名（`remark`）的正则外，还可使用 `!!KEY=VALUE` 按节点元数据精准筛选，并可通过第二个 `!!` 串联节点名正则形成 **“逻辑与（AND）”双条件组合**：

```text
!!<匹配器>=<条件>               # 仅按元数据匹配
!!<匹配器>=<条件>!!<节点名正则>  # 同时满足元数据条件 AND 节点名正则
```

### 全部支持的匹配器一览

| 匹配器 | 匹配目标 | 语法类型 | 示例与说明 |
| --- | --- | --- | --- |
| `!!GROUP=` | 节点所属组名（`node.group`，可用 `tag:<组名>,` 自定义） | 正则包含匹配 | `!!GROUP=AirportA`、`!!GROUP=AirportA!!(香港\|HK)` |
| `!!GROUPID=` | `url=` / `default_url` 中的第 `n+1` 条订阅链接（从 `0` 开始编号） | 范围表达式 | `!!GROUPID=0`（第一条订阅）、`!!GROUPID=1-2`、`!!GROUPID=!0` |
| `!!INSERT=` | `insert_url` 中的第 `n` 条插入链接（**从 `1` 开始编号**，仅匹配插入节点） | 范围表达式 | `!!INSERT=1`（第一条插入链接）、`!!INSERT=1-2`；**注意**：`!!INSERT=0` 不会误匹配普通订阅节点 |
| `!!TYPE=` | 节点协议类型（整串匹配） | 锚定正则 | `!!TYPE=VLESS`、`!!TYPE=(VLESS\|HYSTERIA2\|ANYTLS)` |
| `!!PORT=` | 节点端口号（`1..=65535`） | 范围表达式 | `!!PORT=443`、`!!PORT=8000-9000`、`!!PORT=!80,!443` |
| `!!SERVER=` | 节点服务器主机名 / IP（`node.hostname`） | 正则包含匹配 | `!!SERVER=\.hk\.example\.com$`、`!!SERVER=^1\.2\.` |
| `!!PROVIDER=` | Clash 策略组专用：引用 `proxy-providers`（逗号分隔多个） | 字面名称列表 | `!!PROVIDER=prov1,prov2`（生成 Clash 策略组的 `use:` 字段） |

### `!!TYPE=` 全部合法协议名（共 13 种）

`SS`、`SSR`、`VMESS`、`VLESS`、`TROJAN`、`SNELL`、`HTTP`、`HTTPS`、`SOCKS5`、`WIREGUARD`、`HYSTERIA`、`HYSTERIA2`、`ANYTLS`

> 提示：`!!TYPE=` 使用整串匹配，若同时匹配多个协议请写 `!!TYPE=(SS|VLESS|TROJAN)`。

---

## 3. 范围表达式语法（用于 `!!GROUPID=`、`!!INSERT=`、`!!PORT=`）

多个子条件用英文逗号 `,` 分隔，支持以下 6 种标记：

| 标记形式 | 含义 | 示例 |
| --- | --- | --- |
| `N` | 精确等于 `N`（支持负数） | `0`、`443` |
| `A-B` | 闭区间 `[A, B]` | `1-5`、`8000-9000` |
| `N+` | 大于等于 `N`（`>= N`） | `2+`、`1024+` |
| `N-` | 小于等于 `N`（`<= N`） | `3-`、`1000-` |
| `!N` | 排除等于 `N`（支持负数如 `!-1`） | `!0`、`!2,!3` |
| `!A-B` | 排除闭区间 `[A, B]` | `!2-4` |

**语义保证**：
- **排除始终优先于包含**，与书写顺序无关（例如 `1-5,!3` 与 `!3,1-5` 均排除 `3` 且匹配 `1, 2, 4, 5`）。
- **纯排除表达式**（如 `!0,!2`）会匹配除被排除值之外的所有整数。

---

## 4. 节点过滤、重命名与 Emoji 预处理流水线

每个 `/sub` 请求严格按以下顺序处理节点：

1. **拉取期过滤（`filter_nodes`）**：
   - 先检查 `exclude_remarks`（任意命中即丢弃）。
   - 若 `include_remarks` 非空，必须至少命中一条才保留。
2. **可选组名覆盖**：若传入 `&group=XXX`，覆盖全部节点的 `group` 字段。
3. **预处理阶段（`preprocess_nodes`）**：
   1. **去除旧 Emoji**（`remove_emoji = true`）：剥离节点名开头连续的 4 字节 UTF-8 Emoji 序列（若剥离后为空则保留原名）。
   2. **顺序重命名**（`rename_node`）：按配置顺序逐条执行正则全局替换（格式 `原正则@替换文本`）；若所有规则跑完节点名变空，自动回滚为重命名前的名称。
   3. **添加新 Emoji**（`add_emoji = true`）：按配置顺序匹配，**首个命中即停止**并在节点名前拼接 `<Emoji> <原节点名>`。
   4. **排序**（`sort = true`）：按节点名严格字典序升序排列。
4. **导出期处理**：
   - 若 `append_type = true`，在节点名前追加 `[SS] `、`[VLESS] ` 等协议标签。
   - **名称清洗与去重（`process_remark`）**：将 `=` 替换为 `-`；INI 类目标（Surge/Loon/Quan/QuanX/Mellow）对含逗号的名称加双引号；重名节点自动追加 ` 2`、` 3`……保证全局唯一。

### 常用重命名与 Emoji 示例

```ini
; INI 写法：匹配@替换
rename_node=\(?((x|X)?(\d+)(\.?\d+)?)((\s?倍率?)|(x|X))\)?@ $1x
rename_node=!!GROUPID=0!!^@[机场A] 

; Emoji 写法：匹配,emoji
rule=(港|HK|Hong Kong),🇭🇰
rule=(?i:(?<!North\s)(\bK[O]?R\d*\b|Korea|首尔|韩|韓)),🇰🇷
rule=!!TYPE=VLESS!!美国,🇺🇸⚡
```

---

## 5. 策略组配置语法与目标映射

### 5.1 策略组定义语法（INI vs TOML vs YAML）

支持 7 种策略组类型：`select`、`url-test`、`fallback`、`load-balance`、`relay`、`ssid`、`smart`。

#### INI 反引号格式（`pref.ini` / 外部 `.ini` / `&groups=`）

```ini
; 手动选择 / 链式代理：Group_Name`select|relay`规则1`规则2`...
custom_proxy_group=🚀 节点选择`select`[]♻️ 自动选择`[]🇭🇰 香港节点`[]DIRECT`.*

; 自动测速 / 故障转移 / 负载均衡 / Smart：末尾两段为测速URL与 interval[,timeout][,tolerance]
custom_proxy_group=♻️ 自动选择`url-test`.*`http://www.gstatic.com/generate_204`300,5,100
custom_proxy_group=🔄 故障转移`fallback`.*`http://www.gstatic.com/generate_204`300,5
custom_proxy_group=⚖️ 负载均衡`load-balance`.*`http://www.gstatic.com/generate_204`300,,100
custom_proxy_group=🧠 智能选路`smart`.*`http://www.gstatic.com/generate_204`300,5,50

; 按订阅与协议筛选 + Clash Proxy Provider 引用
custom_proxy_group=⚡ VLESS专线`select`!!TYPE=VLESS!!(港|新|日)
custom_proxy_group=📦 外部机场`select`!!PROVIDER=airport_a,airport_b`[]DIRECT

; SSID 组（Surge / Loon / Quan / QuanX）
custom_proxy_group=📶 网络策略`ssid`default_group`cellular=DIRECT,HomeWiFi=PROXY
```

- **字面引用前缀 `[]`**：以 `[]` 开头表示直接插入该策略组名或内置策略（如 `[]DIRECT`、`[]REJECT`、`[]♻️ 自动选择`），不作为正则匹配节点。
- **空组回退**：若某策略组所有筛选规则均未匹配到任何节点且未引用 `!!PROVIDER=`，自动回退填充 `DIRECT`（Quan/QuanX 为 `direct`），避免客户端加载报错。

#### TOML 结构化格式（支持更多专属字段）

```toml
[[custom_groups]]
name = "⚖️ 负载均衡"
type = "load-balance"
rule = [".*"]
url = "http://www.gstatic.com/generate_204"
interval = 300
timeout = 5
tolerance = 50
strategy = "consistent-hashing"   # 可选: consistent-hashing | round-robin
lazy = true                       # Clash 延迟测速
disable_udp = false               # 兼容 disable-udp 与 disable_udp
persistent = false                # Surge 专属
evaluate_before_use = false       # Surge 专属
```

### 5.2 各目标客户端的策略组映射矩阵

| 策略组类型 | Clash / Mihomo | Surge / Surfboard | Sing-Box | Quantumult X | Quantumult | Loon | Mellow |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `select` | `select` | `select` | `selector` | `static` | `static` | `select` | `[EndpointGroup]` |
| `url-test` | `url-test` | `url-test` | `urltest` | `url-latency-benchmark`<sup>1</sup> | `auto`<sup>1</sup> | `url-test` | `[EndpointGroup]` |
| `fallback` | `fallback` | `fallback` | `urltest` | `available`<sup>1</sup> | `static` | `fallback` | `[EndpointGroup]` |
| `load-balance` | `load-balance` | `load-balance` | `urltest` | `round-robin`<sup>1</sup> | `balance, round-robin`<sup>1</sup> | `load-balance` (`pcc`/`round-robin`) | `[EndpointGroup]` |
| `smart` | 映射为 `url-test` | `smart` | `urltest` | 跳过 | 跳过 | 跳过 | 跳过 |
| `relay` | `relay` | 跳过 | 跳过 | 跳过 | 跳过 | 跳过 | 跳过 |
| `ssid` | 跳过 | `ssid` | 跳过 | `ssid` | `wifi`/`celluar` | `ssid` | 跳过 |

<sup>1</sup> QuanX 与 Quan 中若某测速/均衡组解析后成员数 `< 2`，会自动降级为 `static`（并且不输出无效的 `check-interval`/`tolerance` 参数）。

- **图标保留**：若基础模板（`base/`）原策略组中带有 `icon-url=...`（Surge）或 `img-url=...`（Loon / QuanX），生成同名策略组时会自动保留该图标配置。
- **跳过脚本规则**：遗留 `script:/path/to/script.js` 策略组筛选规则在无 JS 运行时下安全忽略。
