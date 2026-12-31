---
name: deploy-ops
description: >-
  当用户需要部署、配置、安全加固、容器化、配置反向代理、热重载、刷新规则集或排查 subconverter-rs 运行故障时激活此技能。
---

# 部署与运维 `subconverter-rs`

以运维手册 [docs/AGENT-OPS.md](../../../docs/AGENT-OPS.md) 作为唯一操作事实源执行部署与日常运维。

## 执行检查清单

1. **先读运维手册**：查阅 [docs/AGENT-OPS.md](../../../docs/AGENT-OPS.md)，确认 CLI 参数、环境变量（`API_MODE`、`API_TOKEN`、`MANAGED_PREFIX`、`PORT`、`RUST_LOG`）、`setcd()` 工作目录规则以及「热重载 vs 重启」矩阵。
2. **选择部署方案**：
   - Linux 生产主机：预编译静态 musl 包 + `systemd` 单元 + Nginx/Caddy 反向代理（剧本 A & C）。
   - 容器环境：多阶段 `Dockerfile` / Docker Compose + 挂载 `/base` 自定义配置（剧本 B）。
   - 离线定时产出：无头 `-g`/`--gen` 模式配合 `generate.ini`（日常运维章节）。
3. **公网暴露前必做安全加固**：
   - 启用 `API_MODE=true`（并在 `pref.toml` 中设 `api_mode = true`）。
   - 替换示例默认的 `api_access_token = "password"` 为高强度随机密钥（同步 `API_TOKEN`）。
   - 将 `MANAGED_PREFIX` 设为公网 HTTPS 域名（末尾不带 `/`）。
   - 在反向代理层拦截公网访问管理端点（`/readconf`、`/updateconf`、`/refreshrules`、`/flushcache`）。
   - 若无需托管前端页面则置空 `serve_file_root = ""`，并为 `max_allowed_download_size`、`max_allowed_rulesets`、`max_allowed_rules` 设置合理上限。
4. **判断热重载还是重启**：
   - 规则集、策略组、模板、访问令牌、缓存 TTL → 通过 `GET /readconf?token=...` 或 `GET /refreshrules?token=...` 热生效。
   - `listen`、`port`、`aliases`、`serve_file_root`、切换 `api_mode` 路由或修改 `RUST_LOG` → 必须重启进程。
5. **执行零外网依赖的离线冒烟验证**：
   - `curl -sf http://127.0.0.1:${PORT:-25500}/version` 应返回 `subconverter v... backend`。
   - 运行 `docs/AGENT-OPS.md` 中的内联 `vless://` `/sub` 冒烟命令，确认返回 HTTP `200` 且包含 `type: vless`、`proxy-groups:` 与 `rules:`。
