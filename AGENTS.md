# AGENTS.md — `subconverter-rs` 仓库 Agent 规则

> 面向 AI 编码、审查与运维 Agent 的统一根目录规则入口。保持精炼、高信号，并与源码严格同步。

## 1. 项目定位与架构速览

`subconverter-rs` 是 `subconverter` 代理订阅转换后端的 100% Safe Rust（`#![forbid(unsafe_code)]`）重写实现。

- `src/main.rs` — CLI 参数解析（`-f`、`-l`、`-g`、`--artifact`、`-cfw`）、安全 `setcd()`、配置自动发现、环境变量覆盖（`API_MODE`、`API_TOKEN`、`MANAGED_PREFIX`、`PORT`、`RUST_LOG`）、服务与生成器启动。
- `src/config/` — 独立的 TOML / YAML / INI 配置加载器（`pref.*` 与外部配置），以及带作用域校验的 `!!import:` / TOML `import` 展开。
- `src/model/` — 强类型 `Proxy`（13 种协议，零未初始化字段）、SoA 结构 `ProxyTable`、`ProxyGroupConfig`、`RulesetConfig`、`RegexMatchConfig`。
- `src/parser/` — URI 分享链接、Base64、Clash YAML、Surge/Surfboard/Loon/QuanX INI、SIP008/V2Ray/Xray/SSR/SS-Android/SSTap/Netch JSON、SSD 及订阅流量信息解析。
- `src/generator/` — 节点过滤/重命名/Emoji 预处理、`!!` 匹配器、规则转换、`minijinja` 模板渲染及全部 16 种目标导出器。
- `src/server/` — `axum` HTTP 服务（`Arc<RwLock<AppState>>`）、`reqwest`（`rustls-tls`）出站拉取与纯内存 `FetchCache`、无头 `-g/--gen` CLI 生成器。
- `src/utils/` — `TriBool`、Base64、URL 编解码、双层缓存正则引擎（`regex` + 受保护的 `fancy-regex`）、`IniReader`、作用域文件 I/O、MD5。

核心请求主链路（`/sub`）：解析参数与 `auto` UA → 合并 `Settings` 与外部配置 → 加载规则集 → 拉取并解析节点 → 节点过滤（`include`/`exclude`）→ 预处理（去 Emoji / 重命名 / 加 Emoji / 排序）→ `minijinja` 渲染基础模板 → 导出目标格式。

## 2. 不可违背的仓库不变量

1. **严禁 `unsafe` 代码**：`Cargo.toml`、`src/lib.rs`、`src/main.rs` 全局强制 `#![forbid(unsafe_code)]`。不得削弱或绕过，禁止引入 C/C++ FFI 运行时（如 QuickJS、libcurl）。
2. **安全边界不可破坏**：
   - 所有受用户输入影响的文件读取必须强制 `scope_limit = true` 或 `is_path_within_dir()` 规范化目录包含校验。
   - 所有令牌比对必须使用常量时间函数 `ct_eq`；`/getprofile` 在鉴权通过前绝不可暴露文件是否存在。
   - 保持出站 `reqwest` 的 `rustls-tls` HTTPS 证书校验开启。
   - 保持模板 `fetch()` 禁用（始终返回 `""`）以杜绝 SSRF，并保持 `SubConverter-Request` 防环路头校验。
   - 保持 `include`/`exclude` 查询参数的 `REDOS_BLACKLIST` 拦截，以及 `Content-Disposition` 的控制字符/引号清洗。
3. **保持 `base/` 为纯净运行载荷**：
   - `scripts/build_release.sh` 与 `Dockerfile` 会将 `base/` 整目录复制到发布包与镜像 `/base` 中。
   - **严禁**在 `base/` 内放置 `AGENTS.md`、说明草稿或任何 Agent 元数据。
   - **严禁**提交运行时产物（`base/pref.toml`、`base/pref.yml`、`base/pref.ini`、`base/cache/`）。
   - `base/rules/` 与 `base/config/ACL4SSR*.ini` 由 `scripts/update_rules.py -c scripts/rules_config.conf` 统一同步，不要手改批量规则文件。
   - 不得破坏 `scripts/verify_package.py` 校验的 `REQUIRED_FILES` 契约（`pref.example.*`、`base/all_base.tpl`、`snippets/{groups,rulesets,emoji}.toml`、`config/ACL4SSR_Online.ini`、`rules/ACL4SSR/Clash/ChinaDomain.list`）。
4. **锁文件与工具链纪律**：保持 `Cargo.lock` 与 `Cargo.toml` 同步；本地和 CI 测试构建统一使用 `--locked`。
5. **文档单一事实源（SSOT）约束**：
   - `README.md`（默认中文）与 `README-en.md`（补充英文）**仅面向人类阅读**。**严禁**写入源码目录树、Rust 内部实现细节（SoA、SIMD、`#![forbid(unsafe_code)]`）或 `cargo` 开发命令；致谢仅保留原上游仓库 `tindy2013/subconverter`。
   - 修改 CLI 参数、环境变量、HTTP 管理/鉴权逻辑、启动/重载语义、Docker 或打包脚本时，必须同步更新 `docs/AGENT-OPS.md`。
   - 修改协议支持、输出目标、`/sub` 查询参数、`pref.*` 配置键、匹配器、规则转换、模板函数或 `-g` 生成行为时，必须同步更新 `docs/wiki/` 对应章节。

## 3. 强制验证门禁

任何 Rust 代码或配置加载改动完成后，必须全部通过：

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets --locked
cargo test --doc --locked
```

改动 `Dockerfile`、`scripts/`、`base/` 结构或发布工作流时，还需运行打包校验（见 `.agents/skills/release-package/SKILL.md`）。

## 4. 上下文按需路由表（Progressive Disclosure）

仅在任务相关时按需加载深层规则与文档，避免无谓消耗上下文预算：

| 任务场景 | 读取 / 激活入口 |
| --- | --- |
| 修改 `src/` 下 Rust 源码 | `src/AGENTS.md`（进入 `src/` 时自动加载） |
| 编写或修改 `tests/` 下测试与夹具 | `tests/AGENTS.md`（进入 `tests/` 时自动加载） |
| 部署、配置、安全加固、热重载、排障 | `docs/AGENT-OPS.md`（或激活 skill `deploy-ops`） |
| 同步规则集、构建发行包、验证产物或发版 | 激活 skill `release-package`（`.agents/skills/release-package/SKILL.md`） |
| 本地多协议端到端（E2E）测试（sing-box + mihomo + 自动清理） | 激活 skill `subconverter-e2e`（`.agents/skills/subconverter-e2e/SKILL.md`） |
| 检索协议矩阵、API 参数、配置字典、匹配器、模板或 C++ 差异 | `docs/wiki/README.md`（功能知识库总索引） |
| 开发环境初始化 | `.agents/environment.json` |
