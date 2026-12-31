# 08 · 模板系统（`minijinja`）

> **主题**：`minijinja` 模板引擎语法、三大变量命名空间（`global` / `local` / `request`）、全部 15 个内置函数、`{% include %}` 安全沙箱、`all_base.tpl` 结构解剖与 `/render` 调试技巧  
> **关键词**：`minijinja`, `template`, `global`, `local`, `request`, `request._args`, `default`, `UrlEncode`, `UrlDecode`, `find`, `replace`, `getLink`, `fetch`, `include`, `template_path`, `all_base.tpl`, `/render`  
> **关联页面**：[03 HTTP API 参考](./03-http-api-reference.md) · [04 主配置文件参考](./04-configuration-reference.md) · [05 外部配置与档案](./05-external-config-and-profiles.md)

---

## 1. 模板生效位置与基本语法

模板引擎（基于 `minijinja`，兼容 Jinja2 与原版 C++ `inja` 常用语法，并默认开启 `trim_blocks`、`lstrip_blocks` 与安全链式未定义访问）在以下三处生效：

1. **基础配置模板**（`clash_rule_base`、`surge_rule_base`、`singbox_rule_base` 等，如 `base/all_base.tpl`）。
2. **外部配置预处理**（`&config=` 拉取的外部配置文件本身会先做一次模板渲染，再解析 TOML/YAML/INI）。
3. **直接渲染接口**（`GET /render?path=templates/xxx.tpl&...`）。

---

## 2. 变量命名空间与优先级

所有带点号（`.`）的键名会自动构建成嵌套对象树（例如 `clash.http_port` → `global.clash.http_port`）：

| 命名空间 | 数据来源 | 典型用法 |
| --- | --- | --- |
| `global.*` | 主配置 `pref.*` 中 `[template]` / `[[template.globals]]` 定义的变量 | `{{ default(global.clash.http_port, "7890") }}` |
| `local.*` | 外部配置 `[template]` / `[[template_args]]` 定义的变量；导出 Clash 时系统自动注入 `local.clash.new_field_name`（`"true"` / `"false"`） | `{% if local.clash.new_field_name == "true" %}` |
| `request.*` | 本次 HTTP 请求的所有 URL 查询参数（包括非内置自定义参数如 `clash.dns=1`、`singbox.ipv6=1`）；系统确保存在 `request.target`、`request.ver` 以及序列化原参数串 `request._args` | `{% if request.target == "clash" %}`、`{% if default(request.clash.dns, "") == "1" %}` |

> **安全机制**：请求中的 `token` 参数在注入 `request.*` 前会被**强制剔除**，模板永远无法读取或泄漏 API 访问令牌。

---

## 3. 全部内置函数清单（共 15 个）

对照 `src/generator/templates.rs` 逐一核实：

| 函数签名 | 返回类型 | 说明与示例 |
| --- | --- | --- |
| `default(val, fallback)` | 任意 | `val` 未定义或为 `none` 时返回 `fallback`（注意：空字符串 `""` 视为已定义，返回 `""`）。例：`{{ default(global.clash.http_port, "7890") }}` |
| `UrlEncode(val)` | string | 对字符串进行 URL 编码。例：`{{ UrlEncode("a b") }}` → `a%20b` |
| `UrlDecode(val)` | string | URL 解码。例：`{{ UrlDecode("a+b") }}` → `a b` |
| `trim(val)` | string | 去除首尾空白字符 |
| `trim_of(val, char)` | string | 去除首尾指定字符（取 `char` 首字符）。例：`{{ trim_of("/a/", "/") }}` → `a` |
| `find(src, pattern)` | bool | 正则查找 `pattern` 是否匹配 `src` 任意子串。例：`{{ find("HK-01", "HK") }}` → `true` |
| `replace(src, pattern, rep)` | string | 全局正则替换（多行模式）。例：`{{ replace("ab", "a", "c") }}` → `cb` |
| `startsWith(src, prefix)` | bool | 前缀判断 |
| `endsWith(src, suffix)` | bool | 后缀判断 |
| `getLink(suffix)` | string | 拼接 `managed_config_prefix` 与 `suffix`。例：`{{ getLink("/sub") }}` |
| `bool(val)` | bool | 转为布尔值（`true`/`"true"`/`"1"`/非零整数为真，未定义/空/`false`/`"0"` 为假） |
| `string(val)` | string | 强制转为字符串（未定义/空值转 `""`） |
| `or(a, b, ...)` | bool | 多参数逻辑或 |
| `and(a, b, ...)` | bool | 多参数逻辑与 |
| `fetch(url)` | string | **安全禁用占位**：为杜绝 SSRF，始终返回空字符串 `""`，不发起网络请求 |

### 常用控制流写法

```jinja
{# 1. 安全读取可选参数并判断 #}
{% if default(request.clash.dns, "") == "1" %}
dns:
  enable: true
  listen: :1053
{% endif %}

{# 2. 布尔变量转换 #}
{% if bool(default(global.singbox.allow_lan, "")) %}
"listen": "0.0.0.0",
{% else %}
"listen": "127.0.0.1",
{% endif %}

{# 3. 多条件组合 #}
{% if request.target == "clash" or request.target == "clashr" %}
mode: Rule
{% endif %}

{# 4. 引入子模板（受 template_path 沙箱限制） #}
{% include "dns_snippet.tpl" %}
```

---

## 4. `{% include %}` 与 `/render` 安全沙箱

为彻底防止任意文件读取与模板炸弹攻击，`subconverter-rs` 对子模板加载施加四重限制：

1. **目录边界校验**：`[template].template_path` 必须为存在的有效目录（为空或不存在时直接拒绝一切 `include` 与 `/render`）。
2. **规范化防逃逸**：对目标路径执行 `fs::canonicalize()` 后逐路径分量检查 `starts_with(canon_scope)`，彻底拦截 `../`、兄弟目录前缀混淆（如 `templates_evil`）以及指向目录外的符号链接。
3. **加载次数上限**：单次渲染最多加载 `64` 个模板文件（`MAX_LOADED_TEMPLATES = 64`）。
4. **递归深度上限**：最大嵌套递归 `32` 层，自动拦截循环 `include`。

---

## 5. `base/base/all_base.tpl` 结构与内置模板变量

默认配置将全部 9 个需要基础模板的目标统一指向 `base/base/all_base.tpl`，通过 `{% if request.target == "..." %}` 分支输出：

| 目标分支 | 支持的内置变量 | 默认值 |
| --- | --- | --- |
| `clash` / `clashr` | `global.clash.http_port`, `global.clash.socks_port`, `global.clash.allow_lan`, `global.clash.log_level`, `global.clash.external_controller`, `request.clash.dns` (`"1"` 开启 DNS 块), `local.clash.new_field_name` | `7890` / `7891` / `true` / `info` / `127.0.0.1:9090` |
| `singbox` | `global.singbox.allow_lan`, `global.singbox.mixed_port`, `global.clash.external_controller`, `request.singbox.ipv6` (`"1"` 开启 FakeIP 与 TUN IPv6 段) | `false`(模板内)/`true`(`pref.example.toml`) / `2080` / `127.0.0.1:9090` |
| `surge`, `loon`, `quan`, `quanx`, `mellow`, `surfboard`, `sssub` | 输出对应客户端的标准基础配置骨架（Loon/QuanX 含默认策略组图标） | 见 `base/base/all_base.tpl` |

### 使用 `/render` 调试自定义模板

1. 在运行目录创建 `templates/` 并在 `pref.toml` 中设置 `[template]` 下 `template_path = "templates"`。
2. 放入测试模板 `templates/demo.tpl`：
   ```jinja
   port: {{ default(request.p, global.clash.http_port) }}
   dns: {{ default(request.clash.dns, "0") }}
   ```
3. 浏览器或 `curl` 直接预览渲染结果：
   ```bash
   curl "http://127.0.0.1:25500/render?path=templates/demo.tpl&p=17890&clash.dns=1"
   ```
