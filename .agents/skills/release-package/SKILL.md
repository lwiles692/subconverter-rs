---
name: release-package
description: >-
  当用户需要同步上游规则集、构建即拆即用的静态发行包、验证打包产物或准备 subconverter-rs 发版 Tag 时激活此技能。
---

# 构建打包与发布校验 `subconverter-rs`

用于代码门禁检查、同步内置规则集、打包发行产物并执行运行时冒烟验证的确定性流程。

## 执行步骤

1. **运行强制 Rust 验证门禁**：
   ```bash
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets --locked
   cargo test --doc --locked
   ```

2. **（可选）同步上游规则集与 ACL4SSR 配置**（需访问 GitHub 网络）：
   ```bash
   python3 scripts/update_rules.py -c scripts/rules_config.conf
   ```
   执行后检查 `git status`，确保 `base/` 中无运行时脏文件（`pref.{toml,yml,ini}`、`cache/`）或非运行期文件。

3. **构建并生成即拆即用部署目录**：
   ```bash
   # 本地架构构建（可选设置 TARGET=<triple> 与 SUBCONVERTER_VERSION="vX.Y.Z-<sha>"）
   bash scripts/build_release.sh dist/subconverter
   ```
   - `scripts/build_release.sh` 使用 `--release --locked` 编译，复制 `base/` 到输出目录，清理 `pref.{ini,yml,toml}` 与 `cache/`，并将二进制与 `pref.example.*` 同级放置。
   - 若需构建与 CI（`.github/workflows/build.yml`）一致的 Linux 静态 musl 包，配置：
     `CC_<target>=clang`、`AR_<target>=llvm-ar`、`CARGO_TARGET_<TARGET>_RUSTFLAGS="-C link-self-contained=yes -C linker=rust-lld -C target-feature=+crt-static"`。

4. **归档并运行产物结构与运行时冒烟验证**：
   ```bash
   tar czf dist/subconverter_pkg.tar.gz -C dist subconverter
   python3 scripts/verify_package.py dist/subconverter_pkg.tar.gz <rust-target-triple> --run-runtime
   ```
   `scripts/verify_package.py` 会自动核验：
   - 顶层 `subconverter/` 目录与可执行权限位。
   - 全部 `REQUIRED_FILES` 及 `rules/` 下至少 `300` 个规则文件。
   - 不含 `FORBIDDEN_ENTRIES`（`pref.toml`、`pref.yml`、`pref.ini`、`cache`）。
   - 通过 `file` 校验静态链接与架构（macOS 额外执行 `otool -L` 仅允许系统动态库）。
   - `--run-runtime`：在临时 `PORT` 启动服务，验证 `/version`、首次自动复制 `pref.toml`，以及内联 VLESS 节点完整 Clash `/sub` 输出。

5. **发版 Tag 检查清单**（仅在用户明确要求发版时执行）：
   - 核对 `Cargo.toml` 的 `version` 与待推送 SemVer Tag（`vX.Y.Z`）一致。
   - 确认 `Cargo.lock` 已同步提交。
   - 推送 Git Tag 后 `.github/workflows/build.yml` 会自动构建全部 8 平台压缩包 + `SHA256SUMS.txt` 并发布 GitHub Release。
   - 仅推送 Git Tag 会同时触发 `.github/workflows/docker.yml`（推送 `main` 分支不会触发），使用内置 `GITHUB_TOKEN`（`packages: write`）构建并推送 `linux/amd64` + `linux/arm64` 多架构镜像的 `<tag>` 与 `latest` 版本至 `ghcr.io/lwiles692/subconverter-rs`；首次推送后请确认 GHCR Package 可见性已按需设置为 Public。
