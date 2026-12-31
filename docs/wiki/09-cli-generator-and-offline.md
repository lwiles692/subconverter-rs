# 09 · 本地静态生成（CLI 离线模式）

> **主题**：`-g` / `--gen` / `--artifact` 命令行无头生成、`generate.ini` 三种任务模式、退出码规范及定时任务 / CI 离线产出实践  
> **关键词**：`-g`, `--gen`, `--artifact`, `generate.ini`, `profile`, `direct`, `UTF-8 BOM`, `CLI`, `离线生成`  
> **关联页面**：[03 HTTP API 参考](./03-http-api-reference.md) · [05 外部配置与档案](./05-external-config-and-profiles.md) · [AGENT-OPS.md](../AGENT-OPS.md)

---

## 1. 适用场景

当不需要常驻 HTTP 服务，只需按计划把订阅转换为本地静态文件（例如写入 Nginx 静态目录、同步到本地 Clash/Surge 配置目录，或在 CI 中生成脱敏配置）时，可使用无头 CLI 生成模式：

```bash
# 读取工作目录下的 generate.ini，生成全部配置块
./subconverter -g

# 指定主配置文件并仅生成指定区块（多个用英文逗号分隔）
./subconverter -f /opt/subconverter/pref.toml --gen --artifact "clash_prod,surge_prod"
```

该模式会在生成完毕后**直接退出进程**，不绑定任何 TCP 端口。

---

## 2. `generate.ini` 三种任务写法

`generate.ini` 位于工作目录根部（由 `-f` 或可执行文件位置决定）。每个 `[区块名]` 代表一份产出文件，**必填项为 `path=`**（缺失 `path=` 的区块会被记录错误并跳过；目标父目录不存在时会自动创建）。

### 模式一：内联参数直接转换

除 `path=` 外的所有键值对都会作为 `/sub` 参数传入转换流水线（**无需 URLEncode**，且自动附加 `expand=true`）：

```ini
[clash_prod]
path=out/clash.yaml
target=clash
new_name=true
config=config/ACL4SSR.ini
url=https://airport-a.example.com/sub|https://airport-b.example.com/sub
exclude=(剩余流量|到期)
udp=true
emoji=true
```

### 模式二：复用配置档案（`profile=`）

指定 `profile=<档案相对路径>` 时，直接调用 `/getprofile` 内部逻辑（自动使用主配置 `api_access_token` 鉴权并强制 `expand=true`）：

```ini
[from_profile]
path=out/personal.yaml
profile=profiles/example_profile.ini
```

### 模式三：直连下载（`direct=true`）

不经过节点解析与转换，直接通过 `proxy_subscription` 拉取 `url=` 原文并写入 `path=`：

```ini
[raw_ruleset]
path=out/raw.list
direct=true
url=https://example.com/some-config.conf
```

> **UTF-8 BOM 安全修正**：直连下载成功且内容非空时会自动在文件头写入 UTF-8 BOM（`\u{feff}`）；若拉取失败或响应为空，会直接报错而**不会**写出仅含 BOM 的损坏空文件（修复了原版 C++ Bug）。

---

## 3. 命令行退出码与错误处理语义

| 退出码 | 触发原因 |
| :---: | --- |
| `0` | 生成成功（当一次生成多个区块时，个别区块失败会记录错误日志并继续处理剩余区块；若仅选中 1 个区块且该区块失败，则返回 `-1`） |
| `-1`（POSIX `255`） | `generate.ini` 缺失/为空，或单区块模式下转换失败 / 写入文件失败 |
| `-2`（POSIX `254`） | `generate.ini` INI 语法损坏无法解析 |
| `-3`（POSIX `253`） | `--artifact` 中指定的某个区块名在 `generate.ini` 中不存在 |

### 自动化定时更新示例（`cron`）

```cron
# 每 6 小时静默更新本地配置，并记录日志
0 */6 * * * RUST_LOG=info /opt/subconverter/subconverter -f /opt/subconverter/pref.toml -g --artifact "clash_prod" -l /var/log/subconverter-gen.log
```
