# 04 · 主配置文件参考（`pref.toml` / `pref.yml` / `pref.ini`）

> **主题**：配置文件发现顺序、三格式独立探测与语法映射、12 个配置节逐项字典、`TriBool` 语义、`!!import:` 与 TOML `import` 片段引入  
> **关键词**：`pref.toml`, `pref.yml`, `pref.ini`, `api_mode`, `api_access_token`, `default_url`, `insert_url`, `stream_rule`, `time_rule`, `clash_proxies_style`, `managed_config_prefix`, `aliases`, `serve_file_root`, `max_allowed_download_size`, `!!import:`  
> **关联页面**：[05 外部配置与档案](./05-external-config-and-profiles.md) · [06 节点筛选与策略组](./06-node-matching-and-groups.md) · [08 模板系统](./08-template-system.md)

---

## 1. 加载顺序、格式探测与环境变量覆盖

### 1.1 自动发现与首次启动复制顺序

未通过 `-f <path>` 显式指定配置文件时，程序先切换工作目录至可执行文件所在目录，再按以下顺序查找：

1. `pref.toml`
2. `pref.yml`
3. `pref.ini`
4. 若以上均不存在，依次查找示例文件并自动复制：`pref.example.toml` → `pref.toml`，否则 `pref.example.yml` → `pref.yml`，否则 `pref.example.ini` → `pref.ini`。

### 1.2 三格式独立探测

`read_conf_str()` 会按扩展名优先尝试 TOML / YAML / INI，且各解析器彼此独立回退——即使 TOML 文件顶部有 `# common:` 这类形似 YAML 的注释，也不会被错误拦截。

### 1.3 启动期环境变量覆盖

加载完 `pref.*` 后，以下环境变量会覆盖对应配置项（详见 [docs/AGENT-OPS.md](../AGENT-OPS.md#环境变量)）：

- `API_MODE` → `[common].api_mode`
- `API_TOKEN` → `[common].api_access_token`
- `MANAGED_PREFIX` → `[managed_config].managed_config_prefix`
- `PORT` → `[server].port`
- `RUST_LOG` → 运行时日志过滤级别（默认 `info`）

---

## 2. 三种格式的结构差异速查

三种格式语义完全等价，仅数组/表头命名略有差异（对照 `src/config/loader_{toml,yaml,ini}.rs`）：

| 语义块 | `pref.toml`（推荐） | `pref.yml` | `pref.ini` |
| --- | --- | --- | --- |
| 根版本字段 | `version = 1` | 无 | 无 |
| `default_url` / `insert_url` | 字符串数组 `["url1", "url2"]` | 列表或字符串 | 单字符串（`\|` 分隔） |
| 流量/时间提取规则 | `[[userinfo.stream_rule]]` / `[[userinfo.time_rule]]`（`match` + `replace`） | `userinfo.stream_rule` / `time_rule` | `[userinfo]` 下多条 `stream_rule=正则\|格式` |
| 节点重命名 | `[[node_pref.rename_node]]`（`match` + `replace` / `import`） | `node_pref.rename_node` | `[node_pref]` 下多条 `rename_node=匹配@替换` |
| Emoji 规则 | `[[emojis.emoji]]`（`match` + `emoji` / `import`） | `emojis.rules` | `[emojis]` 下多条 `rule=匹配,emoji` |
| 自定义策略组 | 顶层 `[[custom_groups]]` | `proxy_groups.custom_proxy_group`（或 `proxy_group`） | `[proxy_groups]`（或 `[clash_proxy_group]`）下 `custom_proxy_group=` |
| 自定义规则集 | `[ruleset]` 开关 + 顶层 `[[rulesets]]` | `rulesets`（或 `ruleset`）下 `rulesets:` / `surge_ruleset:` | `[rulesets]`（或 `[ruleset]`）下 `ruleset=` / `surge_ruleset=` |
| 模板全局变量 | `[[template.globals]]`（`key` + `value`） | `template.globals`（`{key, value}` 列表） | `[template]` 下直接写 `key=value`（除 `template_path` 外） |
| 路径别名 | 顶层 `[[aliases]]`（`uri` + `target`） | 顶层 `aliases:`（`{uri, target}` 列表） | `[aliases]` 下 `/short=/sub?...` |

---

## 3. 逐节全量参数字典

> 下表中「代码默认」指配置缺失时 `Settings::default()` 的值，「示例默认」指 `base/pref.example.toml` 里的开箱值。

### 3.1 `[common]` 通用核心配置

| 参数名 | 类型 | 代码默认 / 示例默认 | 说明 |
| --- | --- | --- | --- |
| `api_mode` | bool | `true` / `false` | **公网部署务必设为 `true`**：关闭 `/get` 与 `/getlocal` 路由、禁止无有效 `token` 访问本地订阅与 `default_url`、对外部配置引入启用 `scope_limit` |
| `api_access_token` | string | `""` / `"password"` | 管理接口与 `/getprofile` 的主令牌；公网部署必须修改为高强度随机字符串 |
| `default_url` | string / list | `""` / `[]` | 请求未带 `url=` 时使用的默认订阅（`api_mode=true` 时需带有效 `token`） |
| `enable_insert` | TriBool | `Undef` / `true` | 是否自动将 `insert_url` 节点注入每次转换结果 |
| `insert_url` | string / list | `""` / `[""]` | 固定插入的节点或订阅链接（支持 `!!INSERT=1` 按序号匹配，详见 [06 章](./06-node-matching-and-groups.md)） |
| `prepend_insert_url` | bool | `true` / `true` | `true` 将插入节点置于最前，`false` 置于末尾 |
| `exclude_remarks` | list | `[]` / `["(到期\|剩余流量\|时间\|官网\|产品)"]` | 全局排除节点正则列表（支持 `!!` 匹配器） |
| `include_remarks` | list | `[]` / 注释 | 全局保留节点正则列表（非空时仅保留命中节点） |
| `default_external_config` | string | `""` / 注释 | 请求未传 `&config=` 时默认加载的外部配置（本地路径或 HTTP URL） |
| `base_path` | string | `"base"` / `"base"` | **安全边界**：限制外部配置中 `*_rule_base` 允许引用的本地基础模板路径前缀 |
| `clash_rule_base` | string | `""` / `"base/all_base.tpl"` | Clash / ClashR 基础配置模板（本地文件或 URL，支持 `minijinja`） |
| `surge_rule_base` | string | `""` / `"base/all_base.tpl"` | Surge 基础配置模板 |
| `surfboard_rule_base` | string | `""` / `"base/all_base.tpl"` | Surfboard 基础配置模板 |
| `mellow_rule_base` | string | `""` / `"base/all_base.tpl"` | Mellow 基础配置模板 |
| `quan_rule_base` | string | `""` / `"base/all_base.tpl"` | Quantumult 基础配置模板 |
| `quanx_rule_base` | string | `""` / `"base/all_base.tpl"` | Quantumult X 基础配置模板 |
| `loon_rule_base` | string | `""` / `"base/all_base.tpl"` | Loon 基础配置模板 |
| `sssub_rule_base` | string | `""` / `"base/all_base.tpl"` | SIP008 / Shadowsocks Android 基础 JSON 模板 |
| `singbox_rule_base` | string | `""` / `"base/all_base.tpl"` | Sing-Box 基础 JSON 模板 |
| `proxy_config` | string | `""` / `"SYSTEM"` | 拉取外部配置与基础模板的代理：`NONE`/空（直连）、`SYSTEM`（读 `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`）、`http://...`、`socks5://...`、`cors:https://.../` |
| `proxy_ruleset` | string | `""` / `"SYSTEM"` | 拉取规则集的出站代理，语法同上 |
| `proxy_subscription` | string | `""` / `"NONE"` | 拉取原始订阅的出站代理，语法同上 |
| `append_proxy_type` | bool | `false` / `false` | 是否在节点名前添加 `[SS]`、`[VLESS]` 等协议标签 |
| `reload_conf_on_request` | bool | `false` / `false` | 每次 `/sub` 请求前自动重载 `pref.*`（仅在 `!api_mode` 或 `-cfw` 模式下生效） |
| `enable_filter` / `filter_script` | bool / string | `false` / `""` | *仅作配置兼容解析，Rust 版不执行 QuickJS 脚本* |

### 3.2 `[userinfo]` 流量与到期信息提取

当上游订阅未返回 `Subscription-UserInfo` 响应头时，按顺序用正则从节点名称中提取流量与到期时间，合成标准 `Subscription-UserInfo` 响应头：

- **`stream_rule`**：匹配节点名并替换为 `total=...&left=...&used=...` 格式。
  ```toml
  [[userinfo.stream_rule]]
  match = '^剩余流量：(.*?)\|总流量：(.*)$'
  replace = 'total=$2&left=$1'
  ```
- **`time_rule`**：匹配节点名并替换为 `yyyy:mm:dd:hh:mm:ss` 或 `left=<N>d` 格式。
  ```toml
  [[userinfo.time_rule]]
  match = '^过期时间：(\d+)-(\d+)-(\d+) (\d+):(\d+):(\d+)$'
  replace = '$1:$2:$3:$4:$5:$6'
  ```

### 3.3 `[node_pref]` 节点偏好与样式

| 参数名 | 类型 | 代码默认 / 示例默认 | 说明 |
| --- | --- | --- | --- |
| `udp_flag` | TriBool | `Undef` / 注释 | 三态开关：注释/未设则保留原节点设定，`true`/`false` 全局强制覆盖 |
| `tcp_fast_open_flag` | TriBool | `Undef` / 注释 | 三态开关：TCP Fast Open |
| `skip_cert_verify_flag` | TriBool | `Undef` / 注释 | 三态开关：TLS 跳过证书验证（非必要不建议全局设为 `true`） |
| `tls13_flag` | TriBool | `Undef` / 注释 | 三态开关：TLS 1.3 参数 |
| `sort_flag` | bool | `false` / `false` | 按节点名称字典序升序排列 |
| `sort_script` | string | `""` / 注释 | *仅作配置兼容解析，Rust 版不执行 QuickJS 排序脚本* |
| `filter_deprecated_nodes` | bool | `true` / `false` | 过滤过时/不兼容节点（如 Clash `chacha20` 及不兼容 SSR） |
| `append_sub_userinfo` | bool | `true` / `true` | 在响应头写入 `Subscription-UserInfo` |
| `clash_use_new_field_name` | bool | `false` / `true` | 启用 Clash 新字段（`proxies`, `proxy-groups`, `rules`, `ws-opts`） |
| `clash_proxies_style` | string | `"flow"` / `"flow"` | Clash `proxies` 排版风格：`flow`（单行花括号）、`block`（多行缩进）、`compact`（全压缩单行数组） |
| `clash_proxy_groups_style` | string | `"block"` / `"block"` | Clash `proxy-groups` 排版风格：`block` / `flow` / `compact` |
| `singbox_add_clash_modes` | bool | `true` / `true` | 为 Sing-Box 自动注入 `GLOBAL` 选择组与 `Global`/`Direct` Clash 模式路由规则 |
| `rename_node` | list | `[]` / 倍率规整 | 节点重命名规则列表（支持 `import` 引入片段文件） |

### 3.4 `[managed_config]` 托管配置与更新头

| 参数名 | 类型 | 代码默认 / 示例默认 | 说明 |
| --- | --- | --- | --- |
| `write_managed_config` | bool | `false` / `true` | 是否在 Surge / Surfboard 配置顶部写入 `#!MANAGED-CONFIG` 更新头 |
| `managed_config_prefix` | string | `""` / `"http://127.0.0.1:25500"` | 服务端对外可访问的基础 URL 前缀（**不要以 `/` 结尾**）；同时用于 `expand=false` 生成 `/getruleset` 链接及模板 `getLink()` |
| `config_update_interval` | i32(秒) | `0` / `86400` | 客户端自动更新间隔（秒）；Clash 响应头自动折算为小时 |
| `config_update_strict` | bool | `false` / `false` | Surge 到期后是否强制更新 |
| `quanx_device_id` | string | `""` / `""` | Quantumult X 设备 ID |

### 3.5 `[surge_external_proxy]` Surge 外部代理

| 参数名 | 类型 | 代码默认 / 示例默认 | 说明 |
| --- | --- | --- | --- |
| `surge_ssr_path` | string | `""` / 注释 | Surge macOS 使用外部 `ssr-local` 可执行文件路径（为空时 Surge 输出跳过 SSR 节点） |
| `resolve_hostname` | bool | `true` / `true` | 为 Surge 外部 SSR 节点预先 DNS 解析 `addresses=` |

### 3.6 `[emojis]` Emoji 匹配配置

| 参数名 | 类型 | 代码默认 / 示例默认 | 说明 |
| --- | --- | --- | --- |
| `add_emoji` | bool | `false` / `false` | 是否按匹配规则在节点名前添加 Emoji（首个命中即停止） |
| `remove_old_emoji` | bool | `false` / `true` | 是否在重命名前剥离节点名开头的 4 字节 UTF-8 Emoji |
| `emoji` / `rules` / `rule` | list | `[]` / `import = "snippets/emoji.toml"` | 正则与 Emoji 映射表（支持 `!!` 匹配器） |

### 3.7 `[[custom_groups]]` 与 `[ruleset]` / `[[rulesets]]`

- 策略组全语法（`select`, `url-test`, `fallback`, `load-balance`, `relay`, `ssid`, `smart`）见 [06 节点筛选与策略组](./06-node-matching-and-groups.md#5-策略组配置语法与目标映射)。
- 规则集开关与声明（`enabled`, `overwrite_original_rules`, `update_ruleset_on_request`, `[[rulesets]]`）见 [07 规则集与规则转换](./07-rulesets-and-rule-conversion.md)。

### 3.8 `[template]` 模板系统配置

| 参数名 | 类型 | 代码默认 / 示例默认 | 说明 |
| --- | --- | --- | --- |
| `template_path` | string | `"templates"` / `""` | 限制 `{% include %}` 与 `/render` 允许访问的模板根目录（若留空则保留默认 `"templates"`，需注意若该目录不存在则 `include` / `/render` 会被安全拒绝） |
| `globals` | kv list | `{}` / Clash & Sing-Box 默认端口 | 模板中以 `global.<key>` 访问的全局变量（支持点分路径，如 `clash.http_port` → `global.clash.http_port`） |

### 3.9 `[[aliases]]` 路径别名（需重启生效）

将短路径重定向（HTTP `302 Found`）至目标路径，并将原请求的查询参数自动拼接保留：

```toml
[[aliases]]
uri = "/mysub"
target = "/getprofile?name=profiles/my.ini&token=my_profile_token"
```

> **保留路由保护**：内置路由（`/version`、`/sub`、`/getprofile` 等）以及不以 `/` 开头的别名会被自动忽略。修改 `aliases` 后需**重启进程**生效。

### 3.10 `[server]` HTTP 服务配置（需重启生效）

| 参数名 | 类型 | 代码默认 / 示例默认 | 说明 |
| --- | --- | --- | --- |
| `listen` | string | `"127.0.0.1"` / `"0.0.0.0"` | 监听地址；有 Nginx/Caddy 反代时推荐设为 `"127.0.0.1"` |
| `port` | u16 | `25500` / `25500` | 监听端口（可被环境变量 `PORT` 覆盖） |
| `serve_file_root` | string | `""` / `"web"` | 静态文件根目录（作为未命中路由的 fallback）；不需要托管静态页面时请置空 `""` |

### 3.11 `[advanced]` 高级限制与缓存配置

| 参数名 | 类型 | 代码默认 / 示例默认 | 说明 |
| --- | --- | --- | --- |
| `max_allowed_rulesets` | usize | `64` / `64` | 规则集数量上限，`0` 表示不限制 |
| `max_allowed_rules` | usize | `32768` / `0` | 单次转换允许生成的总规则条数上限，`0` 表示不限制 |
| `max_allowed_download_size` | usize | `1048576` (1 MiB) / `0` | 单次出站 HTTP 拉取的最大响应体字节数，`0` 表示不限制 |
| `enable_cache` | bool | `true` / `true` | 总开关；设为 `false` 时将所有缓存 TTL 与失效回退强制归零 |
| `cache_subscription` | i32(秒) | `60` / `60` | 订阅响应内存缓存有效期（秒），`0` 为不缓存 |
| `cache_config` | i32(秒) | `300` / `300` | 外部配置与基础模板内存缓存有效期（秒） |
| `cache_ruleset` | i32(秒) | `21600` / `21600` | 规则集内存缓存有效期（秒） |
| `serve_cache_on_fetch_fail` | bool | `false` / `false` | 上游拉取失败时，若内存中有过期旧缓存则降级返回旧缓存 |
| `skip_failed_links` | bool | `false` / `true` | 多条订阅中部分链接失败时跳过继续转换，而非整体返回 `400` |
| `log_level` / `print_debug_info` | string / bool | `"info"` / `"debug"` | *仅解析保存；运行时日志级别请通过 `RUST_LOG` 环境变量设置* |
| `max_pending_connections` / `max_concurrent_threads` / `async_fetch_ruleset` | num / bool | 兼容字段 | *Tokio/Axum 异步运行时自动调度连接与并发规则拉取，无需手动调优* |

---

## 4. `!!import:` 与 TOML `import` 片段引入

为避免主配置或外部配置过于臃肿，支持将规则集、策略组、Emoji、重命名抽离到 `snippets/` 目录后单层引入：

- **INI 写法**：
  ```ini
  custom_proxy_group=!!import:snippets/groups.txt
  ruleset=!!import:snippets/rulesets.txt
  rule=!!import:snippets/emoji.txt
  rename_node=!!import:snippets/rename_node.txt
  ```
- **TOML 写法**（引入目标 TOML 文件中同名数组键）：
  ```toml
  [[custom_groups]]
  import = "snippets/groups.toml"

  [[rulesets]]
  import = "snippets/rulesets.toml"

  [[emojis.emoji]]
  import = "snippets/emoji.toml"
  ```
- **YAML 写法**：
  ```yaml
  proxy_groups:
    - { import: snippets/groups.txt }
  ```

**安全边界**：
- 仅支持**本地文件**（远程 URL 会被跳过，避免同步配置加载期阻塞与 SSRF）。
- 在外部配置中，当 `api_mode = true` 时强制执行 `scope_limit`（禁止绝对路径、`..` 父级遍历及指向工作目录外的符号链接）。
- 仅展开单层，且每条导入独立分配缓冲，失败或被拒绝的导入绝不会泄漏上一条文件的内容。
