# AGENT-OPS.md — `subconverter-rs` 部署与运维操作手册

> 面向 AI Agent 与运维工程师的确定性、可直接执行的部署、安全加固、日常运维与排障手册。全部事实均核对自当前 Rust 源码（`src/main.rs`、`src/server/`、`Dockerfile`、`scripts/`）。
>
> 功能用法、协议矩阵、`/sub` 参数与配置语法检索请参阅 [功能与用法 Wiki](./wiki/README.md)。

---

## 1. 运行期核心事实表（Runtime Fact Sheet）

| 属性 | 精确行为 |
| --- | --- |
| 可执行文件名 | `subconverter`（Linux/macOS） / `subconverter.exe`（Windows） |
| 默认监听端口 | `25500`（可由环境变量 `PORT` 或 `[server].port` 覆盖） |
| 默认监听地址 | 自带 `pref.example.toml` 为 `0.0.0.0`；无配置加载时 `Settings::default()` 为 `127.0.0.1` |
| 工作目录（`setcd`） | 未传 `-f` 时自动 `chdir` 到二进制所在目录；传入 `-f <path>` 时自动 `chdir` 到 `<path>` 的父目录。**所有相对路径（`base/`、`config/`、`profiles/`、`rules/`、`snippets/`、`templates/`）均相对于该目录解析。** |
| 配置自动发现顺序 | 依次查找 `pref.toml` → `pref.yml` → `pref.ini`；若均不存在，自动复制首个存在的示例文件：`pref.example.toml` → `pref.toml`（否则 `.yml`，否则 `.ini`）。 |
| 缓存机制 | **纯内存 `FetchCache`**（异步 `RwLock` 保护的 `HashMap`），不创建也不读取磁盘 `cache/` 目录；重启或调用 `GET /flushcache` 即清空。 |
| 出站 TLS 校验 | 基于 `rustls-tls` 强制校验 HTTPS 证书与主机名（不同于旧版 C++ libcurl），运行环境必须安装系统 CA 证书（如 `ca-certificates`）。 |
| 出站 HTTP 限制 | 单次请求超时 `15s`，最多跟随 `20` 次重定向，响应体大小受 `max_allowed_download_size` 限制（代码默认 `1048576` 字节，`pref.example.toml` 为 `0` 不限）。 |
| 优雅停机 | 异步捕获 `SIGINT` / `SIGTERM`，排空在途 HTTP 连接后退出。 |
| 健康检查接口 | `GET /version` → HTTP `200`，正文 `subconverter v<VERSION> backend\n`。 |

### 标准运行目录结构

```text
<runtime-dir>/
├── subconverter            # 可执行文件（Docker 镜像中位于 /usr/local/bin/subconverter，WORKDIR /base）
├── pref.toml               # 生效配置（首次启动自动从 pref.example.toml 复制）
├── pref.example.{toml,yml,ini}
├── base/                   # 基础配置模板（如 all_base.tpl）
├── config/                 # 外部配置（ACL4SSR 预设与自定义外部配置）
├── profiles/               # /getprofile 使用的 INI 档案
├── rules/                  # 本地规则集
├── snippets/               # !!import: / TOML import 片段（groups、rulesets、emoji、rename）
├── templates/              # 可选子模板目录（用于 /render 与 {% include %}）
└── generate.ini            # 仅无头 -g/--gen 离线生成模式使用
```

---

## 2. CLI 参数与环境变量

### CLI 启动参数（`src/main.rs`）

| 参数 | 取值 | 作用 |
| --- | --- | --- |
| `-f`, `--file` | `<path>` | 指定主配置文件（`toml`/`yml`/`ini`），并将工作目录切换至该文件所在父目录。 |
| `-l`, `--log` | `<path>` | 将 `tracing` 日志以纯文本（无 ANSI 转义色）追加写入 `<path>`，不再输出到 stdout。 |
| `-g`, `--gen` | *（无）* | 无头 CLI 生成模式：读取 `generate.ini` 生成静态配置后退出，不启动 HTTP 服务。 |
| `--artifact` | `<a,b,...>` | 配合 `-g` 使用，以英文逗号指定仅生成 `generate.ini` 中的部分区块。 |
| `-cfw` | *（无）* | 子进程兼容标志：强制开启 `update_ruleset_on_request = true`，并允许在 `api_mode = true` 下触发 `reload_conf_on_request`。 |

### 环境变量

启动期环境变量在读取 `pref.*` **之后**应用，因而覆盖配置文件中的同名设置（注意：运行中调用 `GET /readconf` 重新读取 `pref.*` 时**不会**再次叠加启动期环境变量）。

| 环境变量 | 生效阶段 | 作用 |
| --- | --- | --- |
| `API_MODE` | 运行期 | 布尔值（`true`/`false`/`1`/`0`），覆盖 `[common].api_mode`。 |
| `API_TOKEN` | 运行期 | 非空字符串，覆盖 `[common].api_access_token`。 |
| `MANAGED_PREFIX` | 运行期 | 非空 URL 前缀（末尾不带 `/`），覆盖 `[managed_config].managed_config_prefix`。 |
| `PORT` | 运行期 | 合法 `u16`（`1..=65535`），覆盖 `[server].port`。 |
| `RUST_LOG` | 运行期 | **`tracing_subscriber` 日志过滤规则（默认 `info`）**。示例：`RUST_LOG=subconverter_rs=debug,info`。 |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`（含小写） | 运行期 | 当 `proxy_config` / `proxy_ruleset` / `proxy_subscription` 为 `"SYSTEM"` 时按顺序读取：`HTTPS_PROXY` → `https_proxy` → `HTTP_PROXY` → `http_proxy` → `ALL_PROXY` → `all_proxy`。 |
| `SUBCONVERTER_VERSION` | 编译期 | 覆盖 `/version` 与 `Server` 响应头中报告的版本号（默认 `v<Cargo.toml version>`）。 |

> **关键日志注意点**：`tracing_subscriber` 在 `main()` 读取 `pref.*` **之前**完成初始化。修改 `pref.toml` 里的 `[advanced].log_level` 或 `print_debug_info` 仅作配置兼容解析，**不会改变运行期日志级别**；排障调日志必须通过环境变量 `RUST_LOG`（以及可选 `-l <file>`）。

---

## 3. 端点鉴权、暴露策略与「热重载 vs 重启」矩阵

### 全部 13 个内置 HTTP 路由

| 路由 | 方法 | 鉴权逻辑 | `api_mode = true` 影响 | 公网暴露建议 |
| --- | --- | --- | --- | --- |
| `/version` | `GET` | 无 | 始终开启 | 可公开（健康检查） |
| `/sub` | `GET`, `HEAD` | 可选 `token`（通过后解锁 `default_url` 与本地订阅文件） | 未提供有效 `token` 时禁用本地文件 `url` 与 `default_url` | 公开（核心转换） |
| `/sub2clashr` | `GET` | 同 `/sub` | 同 `/sub` | 公开 |
| `/surge2clash` | `GET` | 无（按 `!api_mode` 决定是否允许本地文件） | 禁止本地文件订阅 | 公开 |
| `/getruleset` | `GET` | 无 | 本地规则路径强制 `scope_limit` | 公开（`expand=false` 依赖） |
| `/render` | `GET` | 无 | 严格限制在规范化 `template_path` 内（为空或越界返回 `404`） | 按需公开或仅内网 |
| `/getprofile` | `GET` | **始终强制**：主 `api_access_token` 或档案专属 `profile_token`；多档案（`a\|b`）必须使用主令牌 | 未鉴权时在校验文件存在性前统一返回 `403 Forbidden` | 仅配合强 `profile_token` 公开 |
| `/readconf` | `GET` | `token` 匹配 `api_access_token`（**若 `api_access_token` 为空则无鉴权！**） | 重新读取 `pref.*`，并在 `!update_ruleset_on_request` 时刷新规则集 | **必须在反代层拦截** |
| `/updateconf` | `POST` | `token` 匹配 `api_access_token`（**为空则无鉴权！**） | 覆写磁盘 `pref.*`（`type=form` 或 `type=direct`）并重载 | **必须在反代层拦截** |
| `/refreshrules` | `GET` | `token` 匹配 `api_access_token`（**为空则无鉴权！**） | 刷新内存预加载规则集 | **必须在反代层拦截** |
| `/flushcache` | `GET` | `token` 严格等于 `api_access_token`（**均为空时放行！**） | 清空内存 `FetchCache` | **必须在反代层拦截** |
| `/get` | `GET` | 无 | **`api_mode = true` 时不注册路由（`404`）** | 严禁暴露（保持 `api_mode = true`） |
| `/getlocal` | `GET` | 无 | **`api_mode = true` 时不注册路由（`404`）** | 严禁暴露（保持 `api_mode = true`） |

### 热重载（`GET /readconf`）vs 必须重启对照表

由于 `axum::Router` 在 `run_server()` 启动时只构建一次：

| 变更项 | `GET /readconf` 热生效？ | 必须重启进程？ | 备注 |
| --- | :---: | :---: | --- |
| 规则集、策略组、Emoji、重命名、`include`/`exclude`、`userinfo` 规则 | 是 | 否 | 当 `update_ruleset_on_request = false` 时同步重新拉取规则集 |
| `default_external_config`、`*_rule_base`、`base_path`、`template_path`、`template.globals` | 是 | 否 | 下一次请求立即生效 |
| `api_access_token`、`managed_config_prefix`、`proxy_*`、缓存 TTL、上限参数 | 是 | 否 | **注意**：`/readconf` 会以磁盘 `pref.*` 覆盖启动期的 `API_TOKEN`/`MANAGED_PREFIX` 环境变量 |
| `[server].listen`、`[server].port`、`PORT` | **否** | **是** | TCP 监听套接字仅在启动时绑定 |
| `[[aliases]]` | **否** | **是** | 别名重定向路由仅在 `build_router()` 启动期注册 |
| `[server].serve_file_root` | **否** | **是** | `ServeDir` 静态文件服务仅在 `build_router()` 启动期挂载 |
| `[common].api_mode` 切换 `/get`、`/getlocal` 路由注册 | 部分 | **是** | 鉴权判定即时生效，但 `/get` 与 `/getlocal` 路由增删需重启 |
| `RUST_LOG` 或 `-l` 日志路径 | **否** | **是** | `tracing_subscriber` 仅在启动期初始化一次 |

---

## 4. 生产环境安全加固清单

公网暴露服务前，**必须逐项落实**：

1. **开启 API 模式**：在 `pref.toml` 设为 `api_mode = true`（同时设置 `API_MODE=true`），关闭 `/get` 与 `/getlocal`，强制外部配置 `!!import:` 的路径边界校验并禁止未授权本地订阅读取。
2. **替换默认访问令牌**：`pref.example.toml` 默认 `api_access_token = "password"`。用 `openssl rand -hex 24` 生成高强度密钥写入 `pref.toml`（若使用环境变量覆盖，同步配置 `API_TOKEN`），严禁在生产留空 `""`。
3. **本机回环监听**：同机有 Nginx/Caddy 反代时，设置 `[server].listen = "127.0.0.1"`。
4. **反代层封禁管理接口**：对外拒绝 `/readconf`、`/updateconf`、`/refreshrules`、`/flushcache`、`/get`、`/getlocal`，仅允许 `127.0.0.1` / 管理内网访问。
5. **对齐 `managed_config_prefix`**：设为对外 HTTPS 域名（如 `"https://sub.example.com"`，末尾无 `/`），确保 `#!MANAGED-CONFIG` 更新头与 `expand=false` 的 `/getruleset` 链接正确。
6. **关闭无用静态目录**：如不提供 Web 前端，设 `[server].serve_file_root = ""`（示例默认为 `"web"`）。
7. **配置资源上限**：在 `[advanced]` 中避免将上限设为 `0`（不限），推荐显式配置：
   - `max_allowed_download_size = 5242880`（5 MiB）
   - `max_allowed_rulesets = 64`
   - `max_allowed_rules = 32768`
   - `enable_cache = true`，`serve_cache_on_fetch_fail = true`
8. **收紧模板与基础路径边界**：保持 `base_path = "base"`，并将 `template_path` 设为 `"templates"`（若不需要 `/render` 与 `{% include %}` 则设为 `""` 彻底关闭）。

---

## 5. 标准化部署剧本（Deployment Playbooks）

### 剧本 A：预编译静态包 + `systemd`（Linux 生产主机首选）

#### 预编译发行包矩阵

GitHub Releases（`https://github.com/lwiles692/subconverter-rs/releases`）提供 8 平台即拆即用包及 `SHA256SUMS.txt`：

| 压缩包 | 平台 | Rust Target Triple |
| --- | --- | --- |
| `subconverter_linux64.tar.gz` | Linux x86_64（静态 musl） | `x86_64-unknown-linux-musl` |
| `subconverter_aarch64.tar.gz` | Linux ARM64（静态 musl） | `aarch64-unknown-linux-musl` |
| `subconverter_armv7.tar.gz` | Linux ARMv7（静态 musl） | `armv7-unknown-linux-musleabihf` |
| `subconverter_linux32.tar.gz` | Linux x86（静态 musl） | `i686-unknown-linux-musl` |
| `subconverter_darwinarm.tar.gz` | macOS Apple Silicon | `aarch64-apple-darwin` |
| `subconverter_darwin64.tar.gz` | macOS Intel | `x86_64-apple-darwin` |
| `subconverter_win64.zip` | Windows x64（静态 CRT） | `x86_64-pc-windows-msvc` |
| `subconverter_win32.zip` | Windows x86（静态 CRT） | `i686-pc-windows-msvc` |

#### 下载、校验与解包

```bash
# 1. 按主机架构选择包（x86_64 -> subconverter_linux64.tar.gz, aarch64 -> subconverter_aarch64.tar.gz）
VERSION="v0.1.0"
ARCH_PKG="subconverter_linux64.tar.gz"
BASE_URL="https://github.com/lwiles692/subconverter-rs/releases/download/${VERSION}"

curl -fLO "${BASE_URL}/${ARCH_PKG}"
curl -fLO "${BASE_URL}/SHA256SUMS.txt"
grep " ${ARCH_PKG}$" SHA256SUMS.txt | sha256sum -c -

# 2. 创建最小权限系统用户并解包至 /opt/subconverter
sudo useradd --system --no-create-home --shell /usr/sbin/nologin subconverter || true
sudo mkdir -p /opt/subconverter
sudo tar xzf "${ARCH_PKG}" --strip-components=1 -C /opt/subconverter
sudo cp -n /opt/subconverter/pref.example.toml /opt/subconverter/pref.toml
sudo chown -R subconverter:subconverter /opt/subconverter
sudo chmod 640 /opt/subconverter/pref.toml
```

按 [第 4 节](#4-生产环境安全加固清单) 修改 `/opt/subconverter/pref.toml`（`api_mode = true`、高强度 `api_access_token`、`listen = "127.0.0.1"`、`managed_config_prefix`、`serve_file_root = ""` 与资源上限）。

#### `systemd` 服务单元（`/etc/systemd/system/subconverter.service`）

```ini
[Unit]
Description=subconverter-rs proxy subscription converter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=subconverter
Group=subconverter
WorkingDirectory=/opt/subconverter
Environment=RUST_LOG=info
EnvironmentFile=-/etc/subconverter/env
ExecStart=/opt/subconverter/subconverter -f /opt/subconverter/pref.toml
Restart=on-failure
RestartSec=3

# 安全沙箱加固
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/subconverter
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictNamespaces=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
```

> 说明：仅当需要首次自动生成 `pref.toml` 或使用 `POST /updateconf` 时才需保留 `ReadWritePaths=/opt/subconverter`；若配置完全只读，可直接删除该行让目录只读。

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now subconverter
sudo systemctl status subconverter --no-pager
```

---

### 剧本 B：Docker 与 Docker Compose

> 说明：`.github/workflows/docker.yml` 已启用多架构（`linux/amd64`、`linux/arm64`）自动构建，仅在推送 Git Tag（或在 Git Tag 上手动触发 `workflow_dispatch`）时自动构建并推送多架构镜像至 `ghcr.io/lwiles692/subconverter-rs:<tag>` 与 `ghcr.io/lwiles692/subconverter-rs:latest`（普通分支推送如 `main` 不会触发构建），使用内置 `GITHUB_TOKEN`（`packages: write`，无需额外配置密钥）。镜像基于仓库根目录多阶段 `Dockerfile`（构建镜像 `rust:1-slim-bookworm`；运行镜像 `debian:bookworm-slim` + `ca-certificates` + `tzdata`，`WORKDIR /base`，`ENTRYPOINT ["subconverter"]`，`EXPOSE 25500/tcp`）。
>
> **首次推送提醒**：个人账号下首次推送至 GHCR 的镜像默认可见性为 **Private**；如需免登录 `docker pull`，请前往 GitHub 仓库右侧 **Packages → `subconverter-rs` → Package settings → Change visibility** 改为 **Public**。

#### 拉取 GHCR 镜像并启动（推荐）

```bash
docker pull ghcr.io/lwiles692/subconverter-rs:latest

# 带加固参数启动容器
docker run -d \
  --name subconverter \
  --restart unless-stopped \
  -p 127.0.0.1:25500:25500 \
  -e API_MODE=true \
  -e API_TOKEN="replace-with-strong-secret" \
  -e MANAGED_PREFIX="https://sub.example.com" \
  -e RUST_LOG="info" \
  ghcr.io/lwiles692/subconverter-rs:latest
```

#### 本地构建与启动

```bash
# 构建镜像（可选通过 build-arg 注入版本标识，也可标记为 ghcr.io/lwiles692/subconverter-rs:latest）
docker build \
  --build-arg SUBCONVERTER_VERSION="v0.1.0-$(git rev-parse --short HEAD)" \
  -t subconverter:latest .

# 带加固参数启动容器
docker run -d \
  --name subconverter \
  --restart unless-stopped \
  -p 127.0.0.1:25500:25500 \
  -e API_MODE=true \
  -e API_TOKEN="replace-with-strong-secret" \
  -e MANAGED_PREFIX="https://sub.example.com" \
  -e RUST_LOG="info" \
  subconverter:latest
```

#### Docker Compose（`compose.yaml`）

```yaml
services:
  subconverter:
    # 默认直接拉取 GHCR 镜像；如需本地构建可取消下面 build 段注释
    image: ghcr.io/lwiles692/subconverter-rs:latest
    # build:
    #   context: .
    #   dockerfile: Dockerfile
    container_name: subconverter
    restart: unless-stopped
    ports:
      - "127.0.0.1:25500:25500"
    environment:
      TZ: UTC
      API_MODE: "true"
      API_TOKEN: "${SUBCONVERTER_API_TOKEN:?set SUBCONVERTER_API_TOKEN}"
      MANAGED_PREFIX: "https://sub.example.com"
      PORT: "25500"
      RUST_LOG: "info"
    volumes:
      # 只读挂载自定义配置与档案，无需重打镜像
      - ./deploy/pref.toml:/base/pref.toml:ro
      - ./deploy/profiles:/base/profiles:ro
    healthcheck:
      test: ["CMD-SHELL", "exec 3<>/dev/tcp/127.0.0.1/25500 && printf 'GET /version HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -q 'subconverter v' <&3"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
```

#### 二次定制覆盖镜像（固化自定义配置/规则）

```dockerfile
FROM ghcr.io/lwiles692/subconverter-rs:latest
COPY custom-base/ /base/
EXPOSE 25500
```

---

### 剧本 C：反向代理（Nginx / Caddy）

#### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name sub.example.com;

    # TLS 证书由 certbot / acme.sh 管理 ...

    # 封禁管理接口与调试端点，仅允许本机回环调用
    location ~ ^/(readconf|updateconf|refreshrules|flushcache|get|getlocal)$ {
        allow 127.0.0.1;
        allow ::1;
        deny all;
        proxy_pass http://127.0.0.1:25500;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        proxy_pass http://127.0.0.1:25500;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }
}
```

#### Caddy

```caddyfile
sub.example.com {
    @admin path /readconf /updateconf /refreshrules /flushcache /get /getlocal
    handle @admin {
        @allowed remote_ip 127.0.0.1 ::1
        handle @allowed {
            reverse_proxy 127.0.0.1:25500
        }
        respond "Forbidden" 403
    }

    reverse_proxy 127.0.0.1:25500
}
```

---

### 剧本 D：源码构建、规则同步与发行包校验

```bash
# 1. 运行 Rust 质量门禁
cargo clippy --all-targets -- -D warnings
cargo test --all-targets --locked
cargo test --doc --locked

# 2. （可选）从上游同步最新规则集与 ACL4SSR 预设到 base/
python3 scripts/update_rules.py -c scripts/rules_config.conf

# 3. 编译并生成即拆即用部署目录
bash scripts/build_release.sh dist/subconverter
# 可选覆盖编译期版本号：
# SUBCONVERTER_VERSION="v0.1.0-$(git rev-parse --short HEAD)" bash scripts/build_release.sh dist/subconverter

# 4. 打包并执行完整结构 + 运行时冒烟校验
tar czf dist/subconverter_local.tar.gz -C dist subconverter
python3 scripts/verify_package.py dist/subconverter_local.tar.gz x86_64-unknown-linux-gnu --run-runtime
```

Linux 静态 musl 交叉构建（与 `.github/workflows/build.yml` 一致）：

```bash
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=clang \
AR_x86_64_unknown_linux_musl=llvm-ar \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=yes -C linker=rust-lld -C target-feature=+crt-static" \
TARGET=x86_64-unknown-linux-musl \
bash scripts/build_release.sh dist/subconverter
```

---

## 6. 日常运维操作（Day-2 Runbooks）

### 零外网依赖离线冒烟验证

部署、升级或热重载后，均应执行以下离线端到端检查：

```bash
BASE="http://127.0.0.1:25500"

# 1. 存活性与版本确认
curl -sf "${BASE}/version"
# 预期输出: subconverter v0.1.0 backend

# 2. 使用内联 VLESS URI 做全链路离线转换验证（解析 → 规则 → 模板 → Clash 导出）
RESP=$(curl -sf "${BASE}/sub?target=clash&url=vless%3A%2F%2F11111111-2222-3333-4444-555555555555%40127.0.0.1%3A443%3Fsecurity%3Dtls%26sni%3Dsmoke.local%23SmokeNode")
echo "${RESP}" | grep -q "type: vless" \
  && echo "${RESP}" | grep -q "name: SmokeNode" \
  && echo "${RESP}" | grep -q "proxy-groups:" \
  && echo "${RESP}" | grep -q "rules:" \
  && echo "SMOKE OK (${#RESP} bytes)"
```

### 在线热重载、远程更新与缓存清理

通过本机回环调用管理接口（需携带当前 `api_access_token`）：

```bash
TOKEN="<your-api-access-token>"
BASE="http://127.0.0.1:25500"

# 重新读取磁盘 pref.*（若 update_ruleset_on_request = false 会同步刷新规则集）
curl -sf "${BASE}/readconf?token=${TOKEN}"
# 预期: done

# 通过 HTTP 远程推送覆盖新配置（支持 type=form 或 type=direct）
curl -sf -F "data=@newpref.toml" "${BASE}/updateconf?type=form&token=${TOKEN}"
# 或直接发送原文：
curl -sf --data-binary @newpref.toml -H "Content-Type: text/plain" "${BASE}/updateconf?type=direct&token=${TOKEN}"
# 预期: done

# 仅刷新内存中的预加载规则集
curl -sf "${BASE}/refreshrules?token=${TOKEN}"
# 预期: done

# 清空纯内存 FetchCache（订阅、外部配置、规则集缓存）
curl -sf "${BASE}/flushcache?token=${TOKEN}"
# 预期: done
```

> **注意**：`/readconf` 与 `/updateconf` 会从磁盘重新加载 `pref.*`，**不会**重新叠加启动期环境变量（`API_MODE`、`API_TOKEN`、`MANAGED_PREFIX`、`PORT`）。若依赖热重载，请将权威配置直接维护在 `pref.toml` 中。

### 日志与诊断

- 标准输出日志（`systemd` journal / Docker logs）：日常使用 `RUST_LOG=info`，排障时设为 `RUST_LOG=subconverter_rs=debug,tower_http=debug,info`（修改后需重启进程）。
- 文件日志：启动加 `-l /var/log/subconverter/subconverter.log`（纯文本无 ANSI，建议配合 `logrotate` 的 `copytruncate` 轮转）。
- 查看实时日志：`journalctl -u subconverter -f`（systemd）或 `docker logs -f subconverter`（Docker）。

### 无头离线批量生成（`-g` / `--gen`）

适用于 `cron` 或 CI/GitOps 定时产出静态配置文件：

```bash
# 生成 generate.ini 中所有区块
./subconverter -f /opt/subconverter/pref.toml -g

# 仅生成指定区块
./subconverter -f /opt/subconverter/pref.toml -g --artifact "clash_prod,surge_prod"
```

| 退出码 | 含义（`src/server/generator_cli.rs`） |
| --- | --- |
| `0` | 成功（多区块模式下单个失败会记日志并继续；单区块模式下失败返回 `-1`）。 |
| `-1`（POSIX `255`） | `generate.ini` 缺失/为空，或单区块生成/写文件失败。 |
| `-2`（POSIX `254`） | `generate.ini` INI 语法损坏。 |
| `-3`（POSIX `253`） | `--artifact` 指定的区块名在 `generate.ini` 中不存在。 |

---

## 7. 确定性故障排查决策树

| 现象 / HTTP 响应 | 根本原因 | 诊断命令 / 检查点 | 修复方案 |
| --- | --- | --- | --- |
| `400 Invalid target!` | `target` 缺失或不在 16 个支持值中；或 `target=auto` 未命中任何 `User-Agent` 前缀。 | 检查请求 `target=` 与 `User-Agent` 头。 | 显式传入受支持目标（`clash`、`surge`、`singbox`、`quanx`、`loon`、`mixed` 等），参见 `docs/wiki/02-protocols-and-targets.md`。 |
| `/sub` 返回 `400 Invalid request!` | ① 缺 `url=` 且无已授权的 `default_url`/`insert_url`；② `include`/`exclude` 命中 ReDoS 黑名单（`(.*)*`、`(.+)+`、`(a+)+`）。 | 检查 `url`、`include`、`exclude` 查询参数及 `api_mode`。 | 传入 URLEncode 后的 `url=`、改写灾难回溯正则，或附带有效 `token=`。 |
| `400 No nodes were found!` | 解析出的节点全部被 `include`/`exclude`（全局/外部配置/URL）过滤，或源格式无法解析。 | 临时传 `include=&exclude=` 复测并开启 `RUST_LOG=debug`。 | 放宽过滤正则，检查原始订阅格式。 |
| `400 The following link doesn't contain any valid node info: <link>` | 上游拉取失败（HTTP 非 `200`、`15s` 超时、TLS 证书校验失败、超 `max_allowed_download_size`），或 `api_mode=true` 下拒绝本地路径。 | 查看 `RUST_LOG=warn` 中 `outbound fetch failed` 日志；在主机执行 `curl -v <link>`；检查系统 CA 证书。 | 修复上游 URL/证书、调大 `max_allowed_download_size`、配置 `proxy_subscription`，或多订阅场景设 `skip_failed_links = true`。 |
| `/getprofile` 返回 `403 Forbidden` | 缺/错 `token`、多档案 `name=a\|b` 未使用主令牌，或档案不存在/损坏（鉴权通过前统一返回 `403` 防探测）。 | 核对 `token` 与 `api_access_token` / `[Profile].profile_token`，确认路径为工作目录内相对路径。 | 传入正确令牌，确保档案含非空 `[Profile]` 节。 |
| 管理接口返回 `403 Forbidden` | `token` 与当前 `settings.access_token` 不匹配。 | 检查是否曾调用 `/readconf` 导致磁盘 `pref.toml` 覆盖了启动期 `API_TOKEN`。 | 同步 `pref.toml` 中的 `api_access_token` 与 `API_TOKEN`。 |
| `/render` 返回 `404 Not found` | `template_path` 为空、文件不存在，或路径解析（含符号链接）越出规范化 `template_path`。 | 检查 `[template].template_path` 与请求相对路径 `path=`。 | 设置 `template_path = "templates"` 并将模板放入该目录内，传 `path=templates/xxx.tpl`。 |
| `500 Loop request detected!` | 请求携带 `SubConverter-Request` 头（订阅或配置链接指向自身形成死循环）。 | 检查 `url=` / `config=` 是否回指本服务。 | 移除自引用循环链接。 |
| Clash/Surge/Sing-Box/QuanX 返回空 `200` 正文 | 基础模板（`*_rule_base`）拉取失败、`minijinja` 渲染失败或模板语法非合法 YAML/JSON/INI。 | 查 `RUST_LOG=warn` 日志；核对 `setcd()` 工作目录下是否存在 `base/all_base.tpl`。 | 修复基础模板路径与语法，确保落在 `base_path` 范围内。 |
| 外部配置 `rule_base` 或 `!!import:` 被静默忽略 | 安全边界拦截：`rule_base` 未以 `base_path` 开头，或 `api_mode=true` 下 `!!import:` 含 `..`/绝对路径/越界符号链接。 | 检查路径前缀与真实物理路径是否落在运行目录内。 | 将模板放至 `base/`、片段放至 `snippets/`，统一使用相对路径。 |
| `/readconf` 后修改 `port`/`aliases`/`serve_file_root`/`RUST_LOG` 无效 | 上述配置仅在启动期绑定至 `axum::Router` / `tracing_subscriber`。 | 参见 [热重载 vs 必须重启对照表](#热重载get-readconfvs-必须重启对照表)。 | 重启进程（`systemctl restart subconverter` 或 `docker restart subconverter`）。 |
| Surge 6 VLESS 节点未出现在输出中 | 省略 `ver` 时默认 `ver=3`（VLESS 需 `ver=6`），或节点组合违反 Surge 6 规范（如 WS+Reality、无 TLS 的 gRPC、非法 `flow`）。 | 检查请求含 `&ver=6` 并核对节点 `type`/`security`/`flow`。 | 传入 `target=surge&ver=6` 并对照 `docs/wiki/02-protocols-and-targets.md` 核查节点字段。 |
| Sing-Box 输出缺失 VLESS 或部分 Snell 节点 | 预期行为：`singbox` 导出器跳过 `VLESS` 以及 Snell v1–v3、v4 `obfs=tls` 或不合法的 v6 节点（`src/generator/singbox_nodes.rs`）；支持 Snell `v4`（`v5` 映射为 `4`）与 `v6`。 | 检查节点 `proxy_type`、`version`、`psk` 字节长度（v6 需 12–255 字节）、`mode` 与 `obfs`。 | VLESS 请使用 `clash` / `surge&ver=6` / `v2ray`；Snell v1–v3 或 v4 `tls` 混淆请使用 `clash` / `surge`，v6 请确认无 `obfs` 且 `psk`/`mode` 合法。 |
