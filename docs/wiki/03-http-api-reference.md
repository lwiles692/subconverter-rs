# 03 · HTTP API 完整参考

> **主题**：全部 13 个内置 HTTP 接口、`/sub` 全量查询参数、请求头转发与响应头规范、`/getprofile`、`/getruleset`、`/surge2clash`、`/sub2clashr`、`/render` 与管理接口  
> **关键词**：`/sub`, `HEAD`, `/getprofile`, `/getruleset`, `/surge2clash`, `/sub2clashr`, `/render`, `/version`, `/readconf`, `/updateconf`, `/refreshrules`, `/flushcache`, `/get`, `/getlocal`, `Subscription-UserInfo`, `Content-Disposition`  
> **关联页面**：[02 协议与目标矩阵](./02-protocols-and-targets.md) · [05 外部配置与档案](./05-external-config-and-profiles.md) · [07 规则集与规则转换](./07-rulesets-and-rule-conversion.md)

---

## 1. 主转换接口：`GET /sub` 与 `HEAD /sub`

### 1.1 请求方式与 `HEAD` 行为

- `GET /sub?...`：执行完整转换并返回配置正文（`Content-Type: text/plain;charset=utf-8`）。
- `HEAD /sub?...`：解析订阅与流量信息后**跳过导出渲染**，返回 `200 OK` 与 `Subscription-UserInfo` 等响应头、空正文，供客户端快速查询剩余流量与到期时间。

### 1.2 全部查询参数速查表

> 所有包含特殊字符（`&`、`=`、`?`、`#`、`|`、中文、正则符号等）的参数值均需先做 **URLEncode**。  
> 除以下内置参数外，**任意额外自定义参数**（如 `clash.dns=1`、`singbox.ipv6=1`）都会注入模板上下文的 `request.*` 供 `minijinja` 模板读取（敏感参数 `token` 会自动剔除，绝不传入模板）。

#### 核心与来源参数

| 参数 | 必填 | 示例 | 默认值 / 继承来源 | 说明 |
| --- | :---: | --- | --- | --- |
| `target` | **是** | `clash`、`surge`、`auto` | 无 | 输出配置格式，见 [02 协议与目标矩阵](./02-protocols-and-targets.md) |
| `ver` | 否 | `4`、`6` | `3` | Surge 目标版本号（仅 `target=surge` 生效；VLESS 需要 `ver=6`） |
| `url` | 是* | `https%3A%2F%2F...` | `default_url`（需授权） | 原始订阅/节点链接，多条以 `\|` 分隔后编码；支持 `tag:<组名>,`、`data:`、`surge:///install-config`、本地路径（需 `!api_mode` 或有效 `token`） |
| `config` | 否 | `config%2FACL4SSR.ini` | `default_external_config` | 外部配置 URL 或本地路径（受 `base_path` / `scope_limit` 约束） |
| `token` | 否 | `mysecret` | 空 | API 鉴权令牌；在 `api_mode=true` 时提供有效 `token` 可解锁 `default_url` 与本地订阅文件读取 |
| `groups` | 否 | `<URL-safe Base64>` | 主配置 `custom_groups` | 仅在**未指定 `config`** 且非简洁订阅、非 `list=true` 时生效；解码后按 `@` 分隔多条 INI 策略组定义 |
| `ruleset` | 否 | `<URL-safe Base64>` | 主配置 `rulesets` | 同上；解码后按 `@` 分隔多条 INI 规则集定义 |

#### 节点过滤、重命名与装饰参数

| 参数 | 类型 | 示例 | 默认值 / 继承来源 | 说明 |
| --- | --- | --- | --- | --- |
| `include` | 字符串 | `(%E6%B8%AF\|HK)` | 外部配置 / `pref.*` | 仅保留匹配的节点；支持正则、反引号 `` ` `` 分隔多条规则及 `!!` 匹配器；受 ReDoS 黑名单检查 |
| `exclude` | 字符串 | `(%E6%B5%81%E9%87%8F\|%E5%AE%98%E7%BD%91)` | 外部配置 / `pref.*` | 排除匹配的节点；同上支持 `` ` `` 分隔与 `!!` 匹配器；受 ReDoS 黑名单检查 |
| `rename` | 字符串 | `A%40B%60C%40D` | 外部配置 / `pref.*` | 节点重命名规则，格式 `匹配正则@替换文本`，多条用反引号 `` ` `` 分隔，支持 `!!` 前缀与 `\1`/`$1` 反向引用 |
| `emoji` | 布尔 | `true` / `false` | 继承配置 | 快捷开关：显式传入时同时将 `add_emoji` 设为该值并将 `remove_emoji` 设为 `true` |
| `add_emoji` | 布尔 | `true` / `false` | 外部配置 / `pref.*` | 是否按 Emoji 规则在节点名前添加国旗/图标 |
| `remove_emoji` | 布尔 | `true` / `false` | 外部配置 / `pref.*` | 是否先剥离节点名开头的 4 字节 UTF-8 Emoji |
| `append_type` | 布尔 | `true` / `false` | `pref.*` (`false`) | 是否在节点名前追加协议前缀（如 `[SS] `、`[VLESS] `） |
| `group` | 字符串 | `MyAirport` | 保留原组名 | 强制覆盖所有节点的组名（常用于 `ssd` / `ssr` / `quan`） |
| `sort` | 布尔 | `true` / `false` | `pref.*` (`false`) | 是否按节点名进行严格字典序排序 |
| `fdn` | 布尔 | `true` / `false` | `pref.*` (`true`/`false`) | `filter_deprecated_nodes`：过滤目标客户端不兼容的过时加密/协议（如 Clash 中 `chacha20` 及非标准 SSR 协议/混淆） |

#### 协议开关与输出控制参数

| 参数 | 类型 | 示例 | 默认值 / 继承来源 | 说明 |
| --- | --- | --- | --- | --- |
| `udp` | 三态布尔 | `true` / `false` | `node_pref.udp_flag` | 全局覆盖节点 UDP 转发开关（未传时保留节点自身属性） |
| `tfo` | 三态布尔 | `true` / `false` | `node_pref.tcp_fast_open_flag` | 全局覆盖 TCP Fast Open 开关 |
| `scv` | 三态布尔 | `true` / `false` | `node_pref.skip_cert_verify_flag` | 全局覆盖跳过 TLS 证书校验（`skip-cert-verify`） |
| `tls13` | 三态布尔 | `true` / `false` | `node_pref.tls13_flag` | 全局覆盖 TLS 1.3 开关（Surge / QuanX 等支持） |
| `list` | 布尔 | `true` / `false` | `false` | 节点列表模式：仅输出节点（Surge Node List、Clash Proxy Provider、QuanX/Loon 节点行、Sing-Box 节点数组、单链接模式输出未 Base64 编码的明文 URI） |
| `expand` | 布尔 | `true` / `false` | Clash 为 `true`（未指定 `script` 时），其余为 `false` | `true` 将规则全文展开写入配置；`false` 对支持的客户端输出远程引用（Clash `rule-providers`、Surge `RULE-SET`、QuanX `filter_remote`、Loon `Remote Rule`）并自动强制 `new_name=true` |
| `classic` | 布尔 | `true` / `false` | `false` | 配合 `target=clash&expand=false` 使用：为非原生 Clash 规则集生成 `behavior: classical` 的 `rule-providers` |
| `script` | 布尔 | `true` / `false` | `false` | 配合 `target=clash&expand=false` 生成 Clash Python `script.code` 路由脚本（注意：`expand=true` 时会自动关闭 `script`） |
| `new_name` | 布尔 | `true` / `false` | `clash_use_new_field_name` | 启用 Clash 新字段名（`proxies`、`proxy-groups`、`rules`、`ws-opts`） |

#### 插入节点、托管更新与客户端附加参数

| 参数 | 类型 | 示例 | 默认值 / 继承来源 | 说明 |
| --- | --- | --- | --- | --- |
| `insert` | 三态布尔 | `true` / `false` | `common.enable_insert` | 是否将主配置 `insert_url` 中的节点插入本次订阅 |
| `prepend` | 布尔 | `true` / `false` | `common.prepend_insert_url` (`true`) | `true` 将 `insert_url` 节点插在最前，`false` 追加在末尾 |
| `append_info` | 布尔 | `true` / `false` | `node_pref.append_sub_userinfo` (`true`) | 是否在响应头附带 `Subscription-UserInfo` 流量与到期信息 |
| `filename` | 字符串 | `MySub.yaml` | 空 | 设置响应头 `Content-Disposition: attachment` 下载文件名（自动剥离控制字符与引号防头注入） |
| `interval` | 整数(秒) | `86400` | `managed_config.config_update_interval` | 托管配置更新间隔；Surge/Surfboard 写入 `#!MANAGED-CONFIG interval=`，Clash 折算为小时写入响应头 `profile-update-interval` |
| `strict` | 布尔 | `true` / `false` | `managed_config.config_update_strict` | Surge/Surfboard `#!MANAGED-CONFIG` 中 `strict=true\|false` |
| `dev_id` | 字符串 | `92DSAFA` | `managed_config.quanx_device_id` | Quantumult X 远程脚本设备 ID |

> **兼容忽略的 C++ 遗留参数**：`filter_script`、`sort_script`、`upload`、`upload_path` 在当前 Rust 实现中不执行 JS 或 Gist 上传，详见 [10 与原版 C++ 的兼容性与差异](./10-cpp-compatibility-and-differences.md)。

### 1.3 请求头转发与响应头规范

- **中间件行为（全部路由）**：
  - 检测到请求头包含 `SubConverter-Request` 时直接返回 `500 Loop request detected!`（防循环递归请求）。
  - 自动响应 `OPTIONS` 预检并附加 `Access-Control-Allow-Origin: *`、`Server: subconverter/<VERSION>`、`X-Client-IP: <客户端IP>`。
- **向上游拉取订阅时的请求头转发**：
  - 会透传客户端请求头（如 `User-Agent`），但自动过滤 `Host`、`Accept`、`Accept-Encoding`、`Content-Length`、`Connection`、`Transfer-Encoding` 及 `local_*`/`remote_*` 前缀头。
  - 若请求未带 `User-Agent`，默认发送 `subconverter/<VERSION> reqwest/0.12`；始终附加 `SubConverter-Request: 1` 与 `SubConverter-Version: <VERSION>`。
  - 上游响应的内存缓存（`FetchCache`）按 `URL + 解析后代理 + 实际发送的 User-Agent` 隔离，不同客户端 UA 不会互相命中或污染缓存。
- **`/sub` 特有响应头**：
  - `Subscription-UserInfo`：上游订阅响应头、SSD 载荷或节点名正则提取出的流量/到期信息（当 `append_info=true`）。
  - `profile-update-interval`：仅 `clash`/`clashr` 与 `/surge2clash` 返回，值为 `interval / 3600`（小时）。
  - `Content-Disposition`：传入 `filename` 时返回 `attachment; filename="<clean>"; filename*=utf-8''<encoded>`。

---

## 2. 配置档案接口：`GET /getprofile`

将冗长的 `/sub` 参数保存在服务器本地 INI 档案文件中，缩短订阅地址并隐藏原始机场链接：

```text
http://127.0.0.1:25500/getprofile?name=profiles/my.ini&token=<令牌>[&额外覆盖参数]
```

| 参数 | 必填 | 说明 |
| --- | :---: | --- |
| `name` | 是 | 相对于工作目录的档案文件路径（受 `scope_limit` 约束，禁止 `..` 或绝对路径）；支持用 `\|` 合并多个档案（例如 `profiles/a.ini\|profiles/b.ini`，需主令牌） |
| `token` | 是 | 主配置 `api_access_token` **或**该档案 `[Profile]` 节内单独定义的 `profile_token`；多档案合并必须使用主令牌 |
| 其他查询参数 | 否 | 除 `token` 外，请求 URL 上附加的查询参数会追加传递到转换流水线（例如临时加 `&target=surge&ver=6`） |

**安全行为**：未通过令牌校验时，无论目标档案是否存在或格式是否正确，一律返回 `403 Forbidden`，防止攻击者探测服务器文件是否存在。

> 档案文件编写语法见 [05 外部配置与配置档案](./05-external-config-and-profiles.md#4-配置档案profilesini详解)。

---

## 3. 规则转换接口：`GET /getruleset`

将远程或本地规则集实时转换为指定客户端格式（也被 `expand=false` 自动生成的远程规则链接调用）：

```text
http://127.0.0.1:25500/getruleset?type=<1..6>&url=<URL-safe Base64>&group=<type=2时必填，URL-safe Base64>
```

| 参数 | 必填 | 说明 |
| --- | :---: | --- |
| `type` | 是 | 输出规则格式编号（`1`–`6`，见下表） |
| `url` | 是 | 待转换规则地址的 **URL-safe Base64** 编码；支持规则源前缀（如 `clash-domain:https://...`）并用 `\|` 合并多条规则集 |
| `group` | `type=2` 必填 | 策略组名的 **URL-safe Base64** 编码（Quantumult X 每行规则需附带策略组名） |

### `type` 编号对照表

| `type` | 输出格式 | 典型用途 | 空结果占位 |
| :---: | --- | --- | --- |
| `1` | Surge 规则列表（每行一条规则，无策略组） | Surge `RULE-SET` / Loon `Remote Rule` | 空 |
| `2` | Quantumult X 规则（每行附带 `,group`，`IP-CIDR6` 转为 `IP6-CIDR`） | QuanX `[filter_remote]` | 空 |
| `3` | Clash `domain` rule-provider YAML（`payload:` + `'+.example.com'`） | Clash `behavior: domain` | `'--placeholder--'` |
| `4` | Clash `ipcidr` rule-provider YAML（`payload:` + `'1.2.3.0/24'`） | Clash `behavior: ipcidr` | `'0.0.0.0/32'` |
| `5` | Surge `DOMAIN-SET`（`.example.com` / `exact.com`） | Surge `DOMAIN-SET` | 空 |
| `6` | Clash `classical` rule-provider YAML（`payload:` + `- DOMAIN,...`） | Clash `behavior: classical` | `'DOMAIN,--placeholder--'` |

---

## 4. 专用快捷转换接口

### `GET /surge2clash`

直接将完整的 Surge 配置文件 URL 转换为 Clash YAML，保留原 `[Proxy Group]` 与 `[Rule]`（含展开 `RULE-SET` 及 `policy-path`）：

```text
http://127.0.0.1:25500/surge2clash?link=<Surge配置URL>
```

- 省略 `link` 时回退到主配置 `default_url`。

### `GET /sub2clashr`

历史兼容快捷接口，等价于调用 `/sub?target=clashr&url=<sublink>`：

```text
http://127.0.0.1:25500/sub2clashr?sublink=<订阅URL>
```

---

## 5. 模板直接渲染接口：`GET /render`

直接用 `minijinja` 渲染指定模板文件，适合调试自定义模板或动态生成独立配置片段：

```text
http://127.0.0.1:25500/render?path=templates/my.tpl&custom_var=123
```

- `path` **必须**落在主配置 `[template].template_path` 规范化目录内（若 `template_path` 为空或路径越界/符号链接逃逸，直接返回 `404 Not found`）。
- 除 `token` 外的所有查询参数均作为 `request.*` 传入模板。

---

## 6. 管理与辅助接口一览

| 接口 | 方法 | 鉴权要求 | 功能说明 |
| --- | :---: | --- | --- |
| `/version` | `GET` | 无 | 返回 `subconverter v<VERSION> backend\n`，健康检查首选 |
| `/readconf` | `GET` | `token` 匹配 `api_access_token` | 从磁盘重新加载当前 `pref.*` 并在 `!update_ruleset_on_request` 时刷新规则集 |
| `/updateconf` | `POST` | `token` 匹配 `api_access_token` | 需带 `type=form`（multipart/urlencoded）或 `type=direct`（纯正文），覆写磁盘 `pref.*` 并立即重载 |
| `/refreshrules` | `GET` | `token` 匹配 `api_access_token` | 立即重新拉取并刷新内存中的预加载规则集 |
| `/flushcache` | `GET` | `token` 严格等于 `api_access_token` | 清空纯内存 `FetchCache`（订阅、外部配置、规则集缓存） |
| `/get` | `GET` | 仅 `api_mode=false` 注册 | 服务端代理拉取 `?url=<HTTP(S)地址>`（生产环境开启 `api_mode=true` 时路由不存在，返回 `404`） |
| `/getlocal` | `GET` | 仅 `api_mode=false` 注册 | 读取工作目录内 `?path=<相对路径>` 文件（强制 `scope_limit`；`api_mode=true` 时返回 `404`） |

> 生产环境的鉴权边界、热重载 vs 重启矩阵以及反代封禁策略，请参阅 [docs/AGENT-OPS.md](../AGENT-OPS.md#3-端点鉴权暴露策略与热重载-vs-重启矩阵)。
