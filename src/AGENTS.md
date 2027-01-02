# src/AGENTS.md — Rust 源码工程约束

> 作用于 `src/` 全部源码，与根目录 `AGENTS.md` 协同生效。

## 1. 代码安全、风格与模块化

- `#![forbid(unsafe_code)]` 不可妥协：零 `unsafe` 块、零 FFI crate。
- 保持单文件职责单一且紧凑：当前源码最大文件约 370 行；新增协议、导出器或加载器逻辑时应拆分到专注子模块，避免膨胀成巨型文件。
- 公共类型与函数应保持简洁的 rustdoc 注释并维护可运行 doc-test（`cargo test --doc --locked` 为 CI 门禁）。
- `cargo clippy --all-targets -- -D warnings` 必须零告警；除必要窄范围标注（如分发胶水函数的 `too_many_arguments`）外，避免宽泛 `#[allow(...)]`。
- 所有结构体（`Proxy`、`Settings`、`ExternalConfig`、`ExtraSettings`）必须通过显式 `Default` 全量初始化，杜绝残留状态；`explode()` 复用 `Proxy` 缓冲前必须重置 `*node = Proxy::default()`。

## 2. 并发与异步纪律

- `AppState`（`src/server/mod.rs`）由 `Arc<RwLock<AppState>>` 保护。
- **严禁跨 `.await` 持有 `RwLock` 读锁或写锁**：先在短代码块内克隆 `Arc<Settings>` 与 `FetchCache` 并释放锁，再执行网络或文件 I/O。
- `FetchCache` 保持纯内存实现（`Arc<RwLock<HashMap<String, CacheEntry>>>`），缓存键保持 `"{url}\0{resolved_proxy}\0{effective_ua}"`（按实际发送的 `User-Agent` 隔离，防止跨 UA 缓存污染）。
- 区分启动期与热重载边界（`src/server/mod.rs`）：`listen_address`、`listen_port`、`aliases`、`serve_file_root` 与 `api_mode` 决定的 `/get`/`/getlocal` 路由注册在启动期 `build_router()` 固定；运行时 `/readconf` 与 `/updateconf` 仅原子替换 `state.settings` 而不重建 `Router`。

## 3. 性能不变量

- 节点批量过滤与预处理热路径（`src/generator/nodemanip.rs`）必须走 Struct-of-Arrays `ProxyTable` 投影与缓存 SIMD `CompiledBatch`（`regex::RegexSet`）。
- 含环视或反向引用的正则回退至 `fancy-regex`，并由剥离环视后的必要条件 SIMD `regex::Regex` 预过滤保护（`src/utils/regexp/`）。不得绕过全局正则缓存，也不得用回溯正则替代 Clash YAML 块扫描或规则集 `payload:` 线性行扫描。
- 节点重名去重（`process_remark`）必须保持基于 `HashSet` 的均摊 `O(1)` 复杂度。

## 4. 安全与行为不变量（禁止回退）

- **文件作用域（`src/utils/file.rs`）**：
  - `is_in_scope()` 必须拦截绝对路径、`..` 与 Windows 盘符前缀（如 `C:...`）。
  - `file_get(path, true)` 与 `is_path_within_dir(target, scope)` 必须先 `canonicalize` 再按路径分量校验 `Path::starts_with`（防止兄弟目录前缀混淆与符号链接逃逸）。
  - 外部配置 `!!import:` / TOML `import`（`src/config/import.rs`）必须传入 `scope_limit = settings.api_mode`，且每次迭代独立分配内容缓冲，防止跨迭代泄漏。
- **模板沙箱（`src/generator/templates.rs`）**：
  - 保持 `MAX_LOADED_TEMPLATES = 64`、`recursion_limit = 32`、规范化 `include_scope` 限制、自动剔除 `request_params` 中的 `token`，以及 `fetch()` 恒返回 `""`。
- **鉴权与响应头（`src/server/`）**：
  - 令牌比较一律使用 `ct_eq`；`/getprofile` 未通过鉴权时一律返回 `403 Forbidden`（绝不提前返回 `404`/`500` 泄漏文件存在性）。
  - `filename` 必须经 `format_content_disposition()` 清洗控制字符与引号，防止响应拆分。
  - 携带 `SubConverter-Request` 请求头时返回 `500 Loop request detected!`。
- **配置加载器（`src/config/`）**：
  - TOML / YAML / INI 探测必须彼此独立，防止注释（如 `# common:`）误触发格式解析失败并阻断回退。
  - 保持 `TriBool::define()` 语义：仅在 `TriBool::Undef` 时回填默认值（优先级：URL 参数 > 外部配置 > 节点属性 > 全局 `Settings`）。
- **匹配器与解析器（`src/generator/matcher.rs`、`src/parser/`）**：
  - `match_range()` 中排除项（`!N`、`!A-B`）无论书写顺序始终优先于包含项；纯排除表达式匹配所有未排除整数；支持负数排除（`!-1`）。
  - `!!INSERT=` 仅匹配插入节点（`group_id < 0`）；`!!TYPE=` 覆盖全部 `ProxyType`（含 `ANYTLS`）。
- **各导出器格式不变量（`src/generator/`）**：
  - **Clash**：纯数字密码/PSK/`userkey` 必须经 `push_secret` 加双引号；Snell 密钥键为 `psk`，v3–v6 允许输出 `udp: true`，v6 校验 12–255 字节 PSK、`userkey <= 255` 字节、`mode` 且拒绝旧版混淆；Hysteria2 即使 `up`/`down` 字符串为空也保留 `up_speed`/`down_speed`。
  - **Surge 6 VLESS 与 Snell v6（`src/generator/surge_nodes/extra.rs`）**：VLESS 要求 `surge_ver >= 6`，禁止 `ws`/`httpupgrade` 叠加 Reality，禁止无 TLS/Reality 的明文 `grpc`，仅在 raw/tcp + TLS/Reality 下允许 `xtls-rprx-vision` / `xtls-rprx-vision-udp443`，并将 uTLS 指纹严格映射为 `auto`、`apple-26`、`chromium-155` 或 `none`。Snell v6 校验 12–255 字节 PSK、合法 `mode` 并拒绝混淆，省略 `userkey`，对含特殊字符的 `psk`/`underlying-proxy` 双引号转义，Surfboard（`surge_ver = -3`）省略 `reuse` 与 `obfs-uri`。
  - **Sing-Box（`src/generator/singbox_nodes.rs`）**：显式跳过 `VLESS` 以及 Snell v1–v3/无效 v6/v4 `tls` 混淆；导出 Snell `v4`（`v5` 映射为 `4`）与 `v6`（含 `psk`/`userkey`/`reuse`/`mode` 或 `obfs_mode`/`obfs_host`）；AnyTLS 导出出站 `password`；无内联 `[]FINAL`/`[]MATCH` 时保留原 `route.final`；保留正则/进程/包名/用户/入站字段大小写。
  - **规则转换（`src/generator/ruleconvert*.rs`）**：按首逗号前的精确令牌匹配规则类型（禁止宽泛 `starts_with` 误匹配），并在 `max_allowed_rules > 0` 时严格截断。
  - **离线生成 `-g` `direct=true`（`src/server/generator_cli.rs`）**：仅在拉取内容非空时写入 UTF-8 BOM。
- **有意不实现的 C++ 遗留特性**：除非明确需求并以 Safe Rust 重新设计，否则不实现 QuickJS 脚本（`filter_script`、`sort_script`、`!!script:`、`script:`、`[tasks]`）或 GitHub Gist 上传（`upload`、`gistconf.ini`）；保持旧配置键可被解析并安全忽略。
