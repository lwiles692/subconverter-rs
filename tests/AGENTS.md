# tests/AGENTS.md — 测试与夹具约束

> 作用于 `tests/` 下全部集成测试、属性测试与静态夹具，与根目录 `AGENTS.md` 协同生效。

## 1. 离线与确定性原则

- **严禁依赖外网连接**：所有单元测试、集成测试、属性测试与 doc-test 必须完全离线、可重复通过。
- HTTP 服务测试必须通过 `tower::ServiceExt::oneshot` 直接调用 `subconverter_rs::server::build_router()`，或绑定临时本地端口 `127.0.0.1:0` 启动本地桩服务。
- 涉及文件读写与路径越界的测试必须使用 `tempfile::tempdir()`，严禁向 `base/` 或仓库根目录写入运行时产物（`pref.toml`、`cache/` 等）。

## 2. 测试套件职责划分

新增测试应归入对应的既有套件，避免创建零散重复文件：

| 测试文件 | 覆盖范围 |
| --- | --- |
| `tests/parser_tests.rs` | URI、JSON、Clash YAML、Surge/QuanX INI、SSD 与订阅流量信息解析 |
| `tests/exporter_tests.rs` | 全部 16 种目标导出器（含 Surge 6 VLESS、Snell v5、Sing-Box、Clash、Quan/QuanX、Loon、Mellow、SIP008、SSD、单链接） |
| `tests/ruleconvert_tests.rs` | Surge/Clash/QuanX 规则集转换、`max_allowed_rules`、远程规则引用、Clash `rule-providers` 与 Python `script` |
| `tests/nodemanip_tests.rs` | 节点过滤、`!!` 匹配器、范围表达式、重命名、Emoji 匹配、排序与去重 |
| `tests/config_template_tests.rs` | INI/YAML/TOML 配置加载、作用域 `!!import:`、`minijinja` 渲染与 `{% include %}` 沙箱 |
| `tests/http_server_tests.rs` | 全路由端点、鉴权与防探测、CORS、防环路头、`Content-Disposition`、`HEAD /sub` 与路径别名 |
| `tests/generator_cli_tests.rs` | `-g`/`--gen` 无头生成、`--artifact`、退出码与 `direct=true` BOM 行为 |
| `tests/proptest_suite.rs` | 解析器、匹配器、Base64/URL 编解码的 `proptest` 属性模糊测试（无 panic 不变量） |
| `tests/fixtures/` | 脱敏静态协议样本与基准测试输入（严禁包含真实凭据或线上机场链接） |

## 3. 回归测试纪律

- 每次修复功能或安全 Bug，必须补充对应的最小回归测试。
- 严禁削弱安全回归用例（路径穿越、符号链接逃逸、兄弟目录前缀逃逸、ReDoS 黑名单、`/getprofile` 鉴权前防探测、`SubConverter-Request` 防环路、模板 `fetch()` 禁用）。
- 保持夹具脱敏，禁止提交真实订阅 token、生产 UUID 或私有服务器地址。
