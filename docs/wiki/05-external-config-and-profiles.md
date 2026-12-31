# 05 · 外部配置（`&config=`）与配置档案（`profiles/*.ini`）

> **主题**：外部配置三格式编写与覆盖规则、`base_path` 安全边界、内置 ACL4SSR 预设选型、配置档案写法、多档案合并、`profile_token` 鉴权与短链别名实战  
> **关键词**：`config`, `external config`, `ACL4SSR`, `base_path`, `profiles`, `/getprofile`, `profile_token`, `aliases`, `短链`  
> **关联页面**：[03 HTTP API 参考](./03-http-api-reference.md) · [04 主配置文件参考](./04-configuration-reference.md) · [06 节点筛选与策略组](./06-node-matching-and-groups.md)

---

## 1. 外部配置（`&config=`）的工作机制

外部配置用于按请求动态切换规则集、策略组、基础模板、节点过滤/重命名/Emoji 规则以及局部模板变量，支持本地相对路径与远程 HTTP(S) URL，**自动支持 TOML / YAML / INI 三种格式**，且在解析前会先经过 `minijinja` 模板渲染（可使用 `global.*` 与 `request.*` 变量动态生成外部配置本身！）。

### 覆盖语义（重要）

外部配置中**非空**的列表项会**整组覆盖**主配置 `pref.*` 中的对应列表，而不是合并追加：

- 例如：若外部配置定义了哪怕 1 条 `emoji` 规则，则本次转换**仅使用**外部配置的 Emoji 规则，不再沿用 `pref.*` 中的国旗列表。
- 若外部配置中某项为空/未定义（如未写 `rename`），则保留主配置 `pref.*` 中的设定。
- URL 查询参数（如 `&include=`、`&exclude=`、`&rename=`、`&emoji=`）优先级高于外部配置。

### `base_path` 与 `scope_limit` 安全边界

- 外部配置中的 `*_rule_base`（如 `clash_rule_base`、`surge_rule_base` 等）：
  - 若为 HTTP(S) URL：允许拉取（受 `max_allowed_download_size` 限制）。
  - 若为本地路径：**必须**以主配置 `base_path`（默认 `"base"`）开头，且通过规范化路径范围校验，否则静默忽略并回退到主配置模板。
- 外部配置中的 `!!import:` / TOML `import`：在 `api_mode = true` 时强制启用 `scope_limit = true`，禁止绝对路径、父级目录遍历与越界符号链接。
- 外部配置中的规则集总数不得超过 `max_allowed_rulesets`（当 `> 0` 时），超限将拒绝加载该外部配置。

---

## 2. 外部配置三格式对照示例

### TOML 格式（`base/config/example_external_config.toml`）

```toml
version = 1

[custom]
enable_rule_generator = true
overwrite_original_rules = true

clash_rule_base = "base/all_base.tpl"
surge_rule_base = "base/all_base.tpl"

add_emoji = true
remove_old_emoji = true
include_remarks = []
exclude_remarks = ["(到期|剩余流量|官网)"]

[[custom_groups]]
name = "🚀 节点选择"
type = "select"
rule = ["[]♻️ 自动选择", "[]DIRECT", ".*"]

[[custom_groups]]
name = "♻️ 自动选择"
type = "url-test"
rule = [".*"]
url = "http://www.gstatic.com/generate_204"
interval = 300
tolerance = 50

[[rulesets]]
group = "🎯 全球直连"
ruleset = "rules/LocalAreaNetwork.list"

[[rulesets]]
group = "🎯 全球直连"
ruleset = "[]GEOIP,CN"

[[rulesets]]
group = "🚀 节点选择"
ruleset = "[]FINAL"

[[template_args]]
key = "clash.dns.port"
value = "5353"
```

### INI 格式（`base/config/example_external_config.ini`）

```ini
[custom]
enable_rule_generator=true
overwrite_original_rules=true
clash_rule_base=base/all_base.tpl

add_emoji=true
remove_old_emoji=true
exclude_remarks=(到期|剩余流量|官网)

custom_proxy_group=🚀 节点选择`select`[]♻️ 自动选择`[]DIRECT`.*
custom_proxy_group=♻️ 自动选择`url-test`.*`http://www.gstatic.com/generate_204`300,,50

ruleset=🎯 全球直连,rules/LocalAreaNetwork.list
ruleset=🎯 全球直连,[]GEOIP,CN
ruleset=🚀 节点选择,[]FINAL

[template]
clash.dns.port=5353
```

### YAML 格式（`base/config/example_external_config.yml`）

```yaml
custom:
  enable_rule_generator: true
  overwrite_original_rules: true
  clash_rule_base: base/all_base.tpl
  add_emoji: true
  remove_old_emoji: true
  proxy_groups:
    - { import: snippets/groups.txt }
  rulesets:
    - { import: snippets/rulesets.txt }
  template_args:
    - { key: clash.dns.port, value: "5353" }
```

---

## 3. 内置 ACL4SSR 预设清单（`base/config/`）

发行包开箱附带 31 份常用 ACL4SSR 预设，分为**离线本地规则版**（零外网拉取规则，速度快、稳定）与**在线实时规则版**（`Online`，按 `cache_ruleset` 从 GitHub 拉取最新规则）：

| 预设文件名 | 规则来源 | 特点与适用场景 |
| --- | --- | --- |
| `config/ACL4SSR.ini` / `ACL4SSR_Online.ini` | 本地 / 在线 | **默认推荐**：标准全功能分流（自动测速 + 流媒体 + 常见服务 + 去广告） |
| `config/ACL4SSR_Online_Full.ini` | 在线 | **全分组重度版**：按地区（港/台/日/新/美/韩）与细粒度流媒体/平台细分策略组 |
| `config/ACL4SSR_Online_Full_MultiMode.ini` | 在线 | 全分组 + 自动测速 + 故障转移 + 负载均衡多模式切换 |
| `config/ACL4SSR_Online_Full_NoAuto.ini` | 在线 | 全分组但不含自动测速（减少客户端后台测速耗电） |
| `config/ACL4SSR_Online_Full_AdblockPlus.ini` | 在线 | 全分组 + 增强版去广告规则 |
| `config/ACL4SSR_Online_Full_Netflix.ini` / `Google.ini` | 在线 | 全分组强化 Netflix / Google 独立分流 |
| `config/ACL4SSR_Mini.ini` / `ACL4SSR_Online_Mini.ini` | 本地 / 在线 | **精简版**：仅保留基础直连/代理/拦截，低内存设备友好 |
| `config/ACL4SSR_Mini_NoAuto.ini` / `ACL4SSR_Online_Mini_NoAuto.ini` | 本地 / 在线 | 精简无自动测速 |
| `config/ACL4SSR_Mini_Fallback.ini` / `ACL4SSR_Online_Mini_Fallback.ini` | 本地 / 在线 | 精简 + 故障转移（`fallback`） |
| `config/ACL4SSR_Mini_MultiMode.ini` / `ACL4SSR_Online_Mini_MultiMode.ini` | 本地 / 在线 | 精简 + 多测速模式 |
| `config/ACL4SSR_Online_Mini_MultiCountry.ini` / `ACL4SSR_Online_MultiCountry.ini` | 在线 | 增加多国家/地区策略组 |
| `config/ACL4SSR_NoAuto.ini` / `ACL4SSR_Online_NoAuto.ini` | 本地 / 在线 | 标准版去除自动测速 |
| `config/ACL4SSR_Online_NoReject.ini` | 在线 | 去除广告拦截（避免误杀业务接口） |
| `config/ACL4SSR_AdblockPlus.ini` / `ACL4SSR_Online_AdblockPlus.ini` | 本地 / 在线 | 标准版 + 加强去广告 |
| `config/ACL4SSR_NoApple.ini` / `NoMicrosoft.ini` / `NoAuto_NoApple.ini` / `NoAuto_NoApple_NoMicrosoft.ini` | 本地 | 去除 Apple / Microsoft 独立策略组 |
| `config/ACL4SSR_WithChinaIp.ini` / `WithGFW.ini` / `WithChinaIp_WithGFW.ini` | 本地 | 侧重中国 IP 直连 / GFWList 代理模式 |
| `config/ACL4SSR_BackCN.ini` | 本地 | 海外回国分流场景 |

---

## 4. 配置档案（`profiles/*.ini`）详解

当转换参数较长或不想在客户端订阅 URL 中暴露原始机场链接时，推荐把全部参数写入服务器工作目录下的 `profiles/<名称>.ini`，通过 `/getprofile` 调用。

### 4.1 语法规则

- 必须包含 `[Profile]` 节。
- 键名与 `/sub` 查询参数完全一致，但**所有值都无需做 URLEncode**。
- **重复键自动拼接**：
  - 多行 `url=` 自动用 `|` 拼接（可给每条机场链接单独写一行，清晰易维护！）。
  - 多行 `rename=`、`include=`、`exclude=` 自动用反引号 `` ` `` 拼接。
- **独立鉴权 `profile_token`**：可在档案中单独设置 `profile_token=<本档案专用密钥>`，实现多人/多设备隔离分发而无需泄露主 `api_access_token`（注意：使用 `name=a.ini|b.ini` 合并多档案时仅主 `api_access_token` 有效）。

### 4.2 完整档案示例（`profiles/personal.ini`）

```ini
[Profile]
profile_token=my_device_only_secret_2026

target=clash
new_name=true
config=config/ACL4SSR_Online_Full.ini

; 多行 url= 会自动用 | 合并，支持 tag: 分组标注，无需 URLEncode
url=tag:Main,https://airport-a.example.com/sub?token=aaa
url=tag:Backup,https://airport-b.example.com/sub?token=bbb

; 多行 exclude= / rename= 会自动用 ` 合并
exclude=(剩余流量|到期时间|官网)
exclude=测试节点
rename=\s*倍率[:：]?\s*(\d+(\.\d+)?)@ [$1x]

udp=true
tfo=true
emoji=true
filename=MyPersonalSub.yaml
interval=43200
```

调用地址：

```text
https://sub.example.com/getprofile?name=profiles/personal.ini&token=my_device_only_secret_2026
```

同一档案也可在 URL 尾部临时覆盖目标客户端（例如同时给 Surge 6 用）：

```text
https://sub.example.com/getprofile?name=profiles/personal.ini&token=my_device_only_secret_2026&target=surge&ver=6
```

> **提示**：查询参数中附加的同名键会追在档案参数后；不过由于 `get_arg` 取**首次出现**的键值，如需在 URL 动态指定 `target`，建议在档案文件内**不写** `target=`，由调用 URL 或 `[[aliases]]` 传入。

### 4.3 配合 `[[aliases]]` 构造短链实战

1. 在 `profiles/common.ini` 中写好所有 `url=`、`config=`、`exclude=`、`rename=`、`profile_token=sec123`，**省略 `target=`**。
2. 在 `pref.toml` 中配置短链别名：
   ```toml
   [[aliases]]
   uri = "/my-clash"
   target = "/getprofile?name=profiles/common.ini&token=sec123&target=clash&new_name=true"

   [[aliases]]
   uri = "/my-surge6"
   target = "/getprofile?name=profiles/common.ini&token=sec123&target=surge&ver=6"
   ```
3. 重启 `subconverter` 使新别名生效后，客户端只需填写 `https://sub.example.com/my-clash` 或 `https://sub.example.com/my-surge6` 即可自动 302 跳转并获取最新订阅。
