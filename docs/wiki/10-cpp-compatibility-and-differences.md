# 10 · 与原版 C++ 的兼容性、安全增强与差异对照

> **主题**：从原版 C++ `tindy2013/subconverter` 迁移到 `subconverter-rs` 时的完整对照清单——安全加固、已修复的历史 Bug、以及明确不实现/行为变化项  
> **关键词**：`C++`, `迁移`, `差异`, `QuickJS`, `filter_script`, `sort_script`, `!!script:`, `tasks`, `gist`, `upload`, `TLS`, `RUST_LOG`, `FetchCache`, `安全`  
> **关联页面**：[02 协议与目标矩阵](./02-protocols-and-targets.md) · [04 主配置文件参考](./04-configuration-reference.md) · [AGENT-OPS.md](../AGENT-OPS.md)

---

## 1. 安全与稳定性增强清单

| 维度 | 原版 C++ 行为 | `subconverter-rs` 改进 |
| --- | --- | --- |
| **内存与线程安全** | C++ 手动内存管理、存在未初始化结构体字段与全局 `Settings` 并发数据竞争 | 100% Safe Rust，全部结构体显式默认初始化，全局状态由异步 `RwLock` 与原子快照保护 |
| **出站 HTTPS 校验** | libcurl 曾禁用 `CURLOPT_SSL_VERIFYPEER` / `CURLOPT_SSL_VERIFYHOST` | 使用 `rustls-tls` 强制校验 HTTPS 证书与主机名，防止中间人篡改订阅/规则 |
| **路径穿越与符号链接防护** | 字符串前缀检查可被 `../`、兄弟目录前缀或符号链接绕过；外部 TOML 导入曾硬编码 `scope_limit = false` | 规范化路径（`canonicalize`）后逐分量检查 `Path::starts_with`，覆盖 `file_get`、`/render`、`{% include %}` 及全部外部配置 `!!import:` |
| **SSRF 防护** | 模板 `fetch()` 可由不可信模板发起服务端任意请求 | 模板 `fetch()` 强制返回空字符串 `""`；`!!import:` 跳过远程 URL |
| **鉴权与防探测** | 字符串直接比较；`/getprofile` 曾先暴露文件是否存在 | 全站令牌比对使用常量时间比较；`/getprofile` 鉴权通过前一律返回 `403 Forbidden` |
| **响应头注入防护** | `filename` 直接拼入 `Content-Disposition` | 自动剔除 CR/LF/NUL/引号/反斜杠等控制字符，消除 HTTP 响应拆分风险 |
| **ReDoS 与性能** | 部分 YAML 解析和正则存在指数回溯风险 | 线性扫描提取 Clash `proxies:` 与规则 `payload:`；双层缓存正则引擎 + ReDoS 黑名单；O(1) 节点重名去重 |
| **缓存并发模型** | 磁盘文件缓存 + 自旋锁 | 纯内存异步并发 `FetchCache`（按 `URL + 代理 + 实际 User-Agent` 复合键缓存，防止跨 UA 缓存污染） |
| **优雅停机** | 信号处理器中存在异步信号不安全调用 | 基于 Tokio 异步捕获 `SIGINT`/`SIGTERM`，优雅排空在途请求 |

---

## 2. 已修复的原版 C++ 历史 Bug 对照

从原版迁移时，若发现下列边界结果与旧版不同，属于**有意修复的正确行为**：

| 模块 | 原版 C++ 历史缺陷 | `subconverter-rs` 修复后行为 |
| --- | --- | --- |
| **匹配器 `!!INSERT=`** | `!!INSERT=0` 会误匹配 `group_id == 0` 的普通订阅节点 | `!!INSERT=` 仅匹配插入节点（`group_id < 0`），按 `1` 起编号 |
| **匹配器 `!!TYPE=ANYTLS`** | `std::map::at()` 缺键导致崩溃 | 全 13 种协议安全映射，含 `ANYTLS` |
| **范围表达式 `match_range`** | `!-1` 解析错误；`!2,!3` 或 `1-5,!3` 会重置包含状态 | 完整支持负数排除，且排除项始终优先于包含项 |
| **Clash Snell / 密码导出** | Snell 曾误写 `password` 键；纯数字密码未加引号被 YAML 误判为整数 | Snell 正确输出 `psk`，所有纯数字密码/PSK 强制双引号包裹 |
| **Clash / Sing-Box Hysteria2** | `up`/`down` 字符串为空时丢弃数值 `up_speed`/`down_speed` | 即使字符串为空也正确导出速率数值 |
| **Sing-Box AnyTLS** | 误导出入站格式 `users` 而非出站 `password` | 正确导出标准出站 `password` |
| **Sing-Box 规则与 `route.final`** | 缺少 `IP-CIDR6`、`src_` 未转 `source_`、空规则覆盖原有 `route.final`、正则/进程名被强制小写 | 补齐 `IP-CIDR6` 与 `source_*`、保留模板 `route.final`、保留大小写敏感字段原样 |
| **Surge 6 VLESS** | 旧版未按 Surge 6 官方规范校验传输层/流控/指纹 | 严格校验允许组合并将 uTLS 指纹精准映射为 `auto` / `apple-26` / `chromium-155` / `none` |
| **Surge `Smart` 策略组** | INI 解析遗漏 `Smart` 组的测速 URL 与周期参数 | 完整解析 `smart` 组测速 URL、interval、timeout、tolerance |
| **`/surge2clash`** | 展开 `RULE-SET` 时漏逗号且检查过时行缓冲 | 正确拼接 `,group` 并重排 `no-resolve` |
| **Quantumult / QuanX** | Quan `<2` 节点降级 `static` 仍输出探测参数；Quan `nodelist` 漏 `?`；SSID `celluar` 逻辑反转 | 全部修正，降级 `static` 干净无冗余参数 |
| **Loon / Mellow** | Loon `nodelist` 未去重且忽略节点自身 `udp`/`tfo`；Mellow 误读空局部变量 | 均已修复，完整读取节点属性 |
| **TOML 配置加载** | 漏读 `serve_cache_on_fetch_fail`、`[userinfo]` 漏展开导入、漏认 `disable_udp`、注释引发格式误判 | 全部修复，三格式独立探测 |
| **`-g` `direct=true`** | 拉取失败仍写出仅含 UTF-8 BOM 的空文件 | 仅在拉取内容非空时写入 BOM 与文件 |

---

## 3. 明确不实现 / 兼容忽略的 C++ 遗留特性

为保持 100% Safe Rust、零 C/C++ FFI 依赖与最小攻击面，以下原版 C++ 特性**故意不实现**（相关配置键仍可安全留在旧配置文件中，不会导致解析报错）：

| 特性 / 参数 | 原版 C++ 行为 | `subconverter-rs` 当前行为 | 推荐替代方案 |
| --- | --- | --- | --- |
| **QuickJS 脚本筛选/排序/重命名**<br/>（`enable_filter`, `filter_script`, `sort_script`, `!!script:`, `script:`） | 内嵌 QuickJS 执行自定义 JS | **解析并安全忽略**（不执行任何 JS） | 使用内置正则 + `!!` 高级匹配器（`!!GROUP=`/`!!TYPE=`/`!!PORT=`/`!!SERVER=`）与多条顺序重命名规则，覆盖绝大部分筛选/重命名场景 |
| **定时 JS 任务**<br/>（`[tasks]` / `[[tasks]]`） | 内置 Cron 定时运行 JS 脚本 | **不加载/不执行** | 使用操作系统 `cron` / `systemd timer` 调用 `/refreshrules`、`-g` 或外部脚本 |
| **GitHub Gist 自动上传**<br/>（`upload=true`, `upload_path`, `gistconf.ini`） | 转换后自动上传到 GitHub Gist | **不实现** | 使用 `-g` 本地生成后结合 `gh gist edit` / Git / CI 托管，或直接自建 HTTPS `/getprofile` 服务 |
| **模板 `fetch(url)`** | 模板渲染期间拉取外部 URL | **始终返回 `""`**（防 SSRF） | 通过外部配置或预设变量传入所需配置片段 |
| **磁盘 `cache/` 目录** | 在工作目录写入磁盘缓存文件 | **纯内存 `FetchCache`**，不写磁盘 `cache/` | 正常运行无需清理磁盘缓存；清理内存缓存请调用 `GET /flushcache?token=...` |
| **`pref.*` 中 `log_level` / `print_debug_info`** | 动态控制运行期日志输出 | 仅解析进配置结构，**不修改运行期 `tracing` 级别** | 启动前通过环境变量 `RUST_LOG=info` / `RUST_LOG=subconverter_rs=debug` 及 `-l <logfile>` 控制 |
| **`max_pending_connections` / `max_concurrent_threads` / `async_fetch_ruleset`** | 手动配置 libevent 线程池与并发参数 | 仅保留配置兼容，由 Tokio/Axum 异步运行时自动调度并发 | 无需手动调优 |
