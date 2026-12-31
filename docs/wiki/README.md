# `subconverter-rs` 功能与用法知识库（Wiki）

> 面向终端用户与知识检索（人工查阅 / AI Agent `grep` 与 RAG 检索）的全功能权威参考手册。全部内容均对照当前 `subconverter-rs` 源码核实，不含已失效的 C++ 遗留误导信息。
>
> - 产品简介：[README.md](../../README.md) | [English README](../../README-en.md)
> - 部署、安全加固、热重载与排障（面向 Agent/运维）：[docs/AGENT-OPS.md](../AGENT-OPS.md)
> - 仓库开发与 Agent 规则：[AGENTS.md](../../AGENTS.md)

---

## 专题目录索引

| 章节 | 文档 | 核心覆盖范围 | 检索关键词 |
| --- | --- | --- | --- |
| 01 | [快速上手](./01-quick-start.md) | 核心流程、URL 编码、单/多订阅合并、单节点链接、`/surge2clash`、客户端导入、Docker 体验 | `sub`, `URLEncode`, `\|`, `surge2clash`, `Docker`, `Shadowrocket` |
| 02 | [协议与目标客户端矩阵](./02-protocols-and-targets.md) | 13 种协议 × 16 种输出目标全景矩阵、VLESS/Reality/Surge 6 规范、Snell v1–v5、Sing-Box 限制、全部输入源格式、`auto` UA 匹配表 | `VLESS`, `Reality`, `Snell`, `Surge 6`, `Sing-Box`, `Hysteria2`, `AnyTLS`, `auto`, `User-Agent` |
| 03 | [HTTP API 完整参考](./03-http-api-reference.md) | `/sub`（`GET`/`HEAD`）全部 30+ 参数、`/getprofile`、`/getruleset`、`/surge2clash`、`/sub2clashr`、`/render`、管理与辅助接口、请求/响应头 | `/sub`, `target`, `url`, `config`, `expand`, `list`, `classic`, `script`, `/getruleset`, `/getprofile`, `/render` |
| 04 | [主配置文件参考](./04-configuration-reference.md) | `pref.toml` / `pref.yml` / `pref.ini` 加载优先级、三格式语法差异、全 12 个配置节逐项字典、`TriBool`、`!!import:` | `pref.toml`, `pref.yml`, `pref.ini`, `[common]`, `[node_pref]`, `[userinfo]`, `[managed_config]`, `[advanced]`, `!!import:` |
| 05 | [外部配置与配置档案](./05-external-config-and-profiles.md) | `&config=` 外部配置（TOML/YAML/INI）、优先级链、`base_path` 沙箱、内置 ACL4SSR 预设、`profiles/*.ini`、`profile_token`、短链别名 | `config`, `ACL4SSR`, `base_path`, `profiles`, `profile_token`, `aliases`, `短链` |
| 06 | [节点筛选、重命名、Emoji 与策略组](./06-node-matching-and-groups.md) | 正则引擎与 ReDoS 防护、全套 `!!` 匹配器、范围表达式、重命名与 Emoji 流水线、7 种策略组类型及各客户端映射 | `include`, `exclude`, `rename`, `emoji`, `!!GROUP=`, `!!GROUPID=`, `!!INSERT=`, `!!TYPE=`, `!!PORT=`, `!!SERVER=`, `!!PROVIDER=`, `url-test`, `smart`, `ssid` |
| 07 | [规则集与规则转换](./07-rulesets-and-rule-conversion.md) | 5 种规则源前缀、内联规则 `[]`、展开 vs 远程引用（`expand=false` / `classic=true` / `script=true`）、各客户端规则白名单与 Sing-Box 规则聚合 | `ruleset`, `clash-domain`, `clash-ipcidr`, `clash-classic`, `quanx`, `surge`, `rule-providers`, `[]GEOIP`, `[]FINAL`, `[]MATCH` |
| 08 | [模板系统（minijinja）](./08-template-system.md) | `global`/`local`/`request` 变量树、`request._args`、15 个内置函数、`{% include %}` 沙箱、`all_base.tpl` 结构、`/render` 调试 | `minijinja`, `template`, `global`, `local`, `request`, `default`, `getLink`, `include`, `template_path`, `all_base.tpl` |
| 09 | [本地静态生成（CLI 模式）](./09-cli-generator-and-offline.md) | `-g` / `--gen` / `--artifact`、`generate.ini` 三种任务模式（参数/`profile`/`direct`）、退出码与离线自动化 | `-g`, `--gen`, `--artifact`, `generate.ini`, `direct`, `UTF-8 BOM` |
| 10 | [与原版 C++ 的兼容性与差异](./10-cpp-compatibility-and-differences.md) | 安全增强、已修复的 C++ 历史 Bug 清单、明确不实现或兼容忽略的特性（QuickJS、Gist 上传、磁盘缓存、`log_level`） | `C++`, `QuickJS`, `filter_script`, `sort_script`, `tasks`, `gist`, `upload`, `RUST_LOG` |

---

## 按需求速查（Task-to-Page Lookup）

| 我想做什么 | 跳转位置 |
| --- | --- |
| 将一条或多条机场订阅合并转为 Clash / Surge / Sing-Box 配置 | [01 快速上手 · 处理多份订阅](./01-quick-start.md#2-合并多份订阅与节点链接) |
| 确认 VLESS Reality、Snell v5、Hysteria2、AnyTLS 在哪些客户端可用 | [02 协议与目标客户端矩阵 · 协议 × 输出目标矩阵](./02-protocols-and-targets.md#2-协议--输出目标兼容矩阵) |
| 导出 Surge 6 的 VLESS / Reality 节点或排查指纹映射 | [02 协议与目标客户端矩阵 · VLESS on Surge 6 专项规范](./02-protocols-and-targets.md#4-vless-on-surge-6-专项规范) |
| 使用同一个订阅链接按不同客户端 `User-Agent` 自动输出格式 | [02 协议与目标客户端矩阵 · target=auto 识别表](./02-protocols-and-targets.md#6-targetauto-完整-user-agent-匹配表) |
| 查找 `/sub` 某个查询参数（如 `tfo`、`udp`、`scv`、`fdn`、`list`、`expand`、`classic`、`new_name`）的精确语义 | [03 HTTP API 完整参考 · /sub 全部查询参数](./03-http-api-reference.md#12-全部查询参数速查表) |
| 只输出节点列表（Surge Node List / Clash Proxy Provider / 解码后 URI） | [03 HTTP API 完整参考 · list 参数](./03-http-api-reference.md#12-全部查询参数速查表) |
| 把 Surge 规则集转成 Clash rule-provider 或 Quantumult X 分流规则 | [03 HTTP API 完整参考 · /getruleset](./03-http-api-reference.md#3-规则转换接口get-getruleset) |
| 隐藏机场原链接与长参数，用短链接安全分发订阅 | [05 外部配置与配置档案 · 配置档案与短链实战](./05-external-config-and-profiles.md#43-配合-aliases-构造短链实战) |
| 给不同订阅分别打上 `tag:` 标签，再按订阅来源拆入不同策略组 | [06 节点筛选与策略组 · !!GROUP= 与 !!GROUPID=](./06-node-matching-and-groups.md#2-高级匹配器语法) |
| 过滤流量/到期节点、统一重命名倍率、自动匹配国旗 Emoji | [06 节点筛选与策略组 · 节点预处理流水线](./06-node-matching-and-groups.md#4-节点过滤重命名与-emoji-预处理流水线) |
| 不展开上万条规则，改用 Clash `rule-providers` 或 Surge `RULE-SET` 远程引用 | [07 规则集与规则转换 · 展开模式 vs 远程引用](./07-rulesets-and-rule-conversion.md#3-展开模式-vs-远程引用模式) |
| 在基础模板中通过 URL 参数动态开关 DNS、IPv6 或自定义端口 | [08 模板系统 · 变量与内置函数](./08-template-system.md#2-变量命名空间与优先级) |
| 不开 HTTP 服务，直接命令行离线生成配置文件 | [09 本地静态生成](./09-cli-generator-and-offline.md) |
| 从原版 C++ `subconverter` 迁移，排查为何 `filter_script`/`upload`/Gist/磁盘缓存不生效 | [10 与原版 C++ 的兼容性与差异](./10-cpp-compatibility-and-differences.md#3-明确不实现--兼容忽略的-c-遗留特性) |
| 在 Linux / Docker / Nginx / Caddy 上部署、加固、热重载或排障 | [AGENT-OPS.md（部署与运维手册）](../AGENT-OPS.md) |

---

## `/sub` 请求处理全链路与配置覆盖优先级

```mermaid
flowchart LR
    Req["HTTP GET/HEAD /sub"] --> UA["解析参数 & target=auto UA 识别"]
    UA --> Cfg["加载配置链<br/>pref.* → default_external_config / &config= → URL 参数"]
    Cfg --> Rules["加载规则集<br/>内存预载 / 按请求刷新"]
    Rules --> Fetch["抓取订阅 & 解析节点<br/>insert_url + url (含 tag:/data:/本地文件)"]
    Fetch --> Filter["节点过滤<br/>exclude_remarks / include_remarks"]
    Filter --> Prep["节点预处理<br/>remove_emoji → rename → add_emoji → sort"]
    Prep --> Tpl["minijinja 渲染 base 模板<br/>global / local / request"]
    Tpl --> Export["导出目标格式 + 组装响应头<br/>Subscription-UserInfo / Content-Disposition"]
```

**参数覆盖优先级（从高到低）**：

1. **URL 查询参数**（如 `&udp=true`、`&exclude=...`、`&rename=...`、`&emoji=...`）
2. **外部配置**（`&config=` 指定的文件/URL，或 `pref.*` 中的 `default_external_config`）
3. **节点自身属性**（仅针对三态开关 `udp` / `tfo` / `scv` / `tls13`）
4. **主配置文件**（`pref.toml` > `pref.yml` > `pref.ini`）
5. **程序内置默认值**（以及启动期环境变量覆盖 `API_MODE` / `API_TOKEN` / `MANAGED_PREFIX` / `PORT`）
