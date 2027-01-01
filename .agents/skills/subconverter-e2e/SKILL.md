---
name: subconverter-e2e
description: >-
  Runs full end-to-end (E2E) verification for subconverter-rs using local
  multi-protocol sing-box proxy nodes, an isolated subconverter server,
  multi-format conversion checks, live mihomo data-plane tests, and optional
  Surge 6 / baseline parity validation — with mandatory automated and manual
  cleanup of all test processes and temporary artifacts. Use when testing
  subconverter-rs end-to-end, verifying protocol parsers/exporters against
  mihomo or sing-box, validating routing/providers/Surge 6 output, or
  confirming no regression after parser, generator, or server changes.
---

# subconverter-rs E2E Testing

Run isolated, localhost-only end-to-end verification across **20 live `sing-box` proxy nodes** (13 core + 7 VLESS, including `httpupgrade`), **static edge-case nodes** (Snell v3–v5, scientific-notation `short-id`), **multi-format conversion outputs**, **`mihomo` core data-plane routing/provider tests**, and optional **Surge 6 profile validation** and **baseline parity diffing**.

Detailed node, format, and conversion tables live in [references/test_matrix.md](./references/test_matrix.md).

## Prerequisites

- **Rust toolchain** (`cargo`) when building `subconverter` from source (skip with `--bin`).
- **Python 3.9+** (standard library only — no `pip install`).
- **`openssl`** for generating ephemeral self-signed TLS certificates (`CN=localhost`, SAN `DNS:localhost,DNS:e2e.local,IP:127.0.0.1`).
- **`mihomo` & `sing-box`** (optional preinstall): if not passed via `--mihomo-bin` / `--singbox-bin` or found in `PATH`, [`scripts/run_e2e.py`](./scripts/run_e2e.py) downloads the latest GitHub Release binaries into the isolated temp workspace and deletes them during cleanup.

## Quick Start

From the repository root:

```bash
# Full E2E suite (builds debug binary, auto-fetches mihomo/sing-box if missing, cleans up everything)
python3 .agents/skills/subconverter-e2e/scripts/run_e2e.py

# Test an existing binary (e.g., release build) and compare against a baseline binary
python3 .agents/skills/subconverter-e2e/scripts/run_e2e.py \
  --bin target/release/subconverter \
  --compare-bin /path/to/baseline/subconverter

# Offline mode (provide local binaries and skip remote Surge 6 validator)
python3 .agents/skills/subconverter-e2e/scripts/run_e2e.py \
  --mihomo-bin /path/to/mihomo \
  --singbox-bin /path/to/sing-box \
  --no-surge-validate
```

### CLI Options

| Flag | Description |
| --- | --- |
| `--repo-root PATH` | Repository root (default: auto-detected from script location or CWD). |
| `--bin PATH` | Existing `subconverter` binary to test (skips `cargo build`). |
| `--release` | Build with `cargo build --release --locked` when `--bin` is omitted. |
| `--mihomo-bin PATH` | Existing `mihomo` binary (env fallback: `MIHOMO_BIN`, then `PATH`, then auto-download). |
| `--singbox-bin PATH` | Existing `sing-box` binary (env fallback: `SINGBOX_BIN`, then `PATH`, then auto-download). |
| `--compare-bin PATH` | Optional baseline `subconverter` binary for side-by-side HTTP status and line-diff parity reporting. |
| `--no-surge-validate` | Skip `POST https://services.nssurge.com/v1/config/validate` check on `surge&ver=6` output. |
| `--keep-artifacts` | Preserve `/tmp/subconv-e2e-*` for debugging after stopping all processes (**you must manually delete it afterwards**). |
| `--timeout SEC` | Per-request timeout in seconds (default: `15`). |

## E2E Workflow Phases

1. **Isolated Setup**
   - Creates a fresh temp workspace `/tmp/subconv-e2e-*` and allocates unique ephemeral `127.0.0.1` TCP/UDP ports.
   - Generates a self-signed TLS cert (`openssl`) and dynamic REALITY X25519 keypair (`sing-box generate reality-keypair`).
   - Starts an embedded TLS 1.3 dummy handshake server (for REALITY) and a local `ThreadingHTTPServer` serving `/echo`, `/generate_204`, multi-format subscriptions, external INI configs, and `/rules/e2e_custom.list`.
   - Starts a single `sing-box` server hosting all **20 live proxy nodes**, routing synthetic `*.test` domains via `override_address: "127.0.0.1"` so zero proxy test traffic leaves localhost.
   - Stages an isolated `subconverter` instance in `work-rs/` (copied `base/`, generated `pref.toml` with `listen = "127.0.0.1"` and `proxy_* = "NONE"`) and polls `GET /version`.

2. **Conversion Matrix & Schema Validation**
   - Exercises `/sub` across Clash, ClashR, Surge 4/6, QuanX, Loon, Sing-Box, SS/V2Ray/Trojan/Mixed nodelists, `list=true`, `expand=false`, `sort=true&append_type=true`, `include`/`exclude`/`rename`, `!!TYPE=VLESS` groups, Snell v3–v5, and VLESS `httpupgrade` (Clash `ws-opts.v2ray-http-upgrade: true` + `network: httpupgrade`, URI, Surge 6, Xray JSON).
   - Validates every generated Clash/ClashR config with `mihomo -t -d <tmp>/mihomo-home -f <file>`.
   - Validates generated `surge&ver=6` output (VLESS + Snell v4/v5) against `POST https://services.nssurge.com/v1/config/validate` (`User-Agent: curl/8.5.0`; reports `SKIP` if unreachable, `FAIL` if reachable and `valid != true`).
   - Optionally runs a second isolated baseline instance (`--compare-bin`) and reports side-by-side status and diff line counts.

3. **Live `mihomo` Data-Plane Verification**
   - Tests all **20 live nodes** (13 core + 7 VLESS): selects each node via Clash API (`PUT /proxies/<group>` → `204`), verifies HTTP proxy (`GET http://e2e-proxy.test:<port>/echo` → `200` + echo token), verifies RFC 1928 SOCKS5 proxy (`200` + echo token), queries `/delay`, and asserts the exact `sing-box` inbound-tag hit count delta in `singbox.log` is `>= 2`.
   - Tests **6 routing & policy-group checks**: `DOMAIN->Proxy`, `IP-CIDR->DIRECT` (`sb_delta == 0`), `DOMAIN->REJECT` (blocked, `sb_delta == 0`), `DOMAIN->Auto (url-test)`, `DOMAIN->Fallback`, and `DOMAIN->LB (load-balance)`.
   - Tests **`rule-providers`** (`expand=false` + `GET /providers/rules` + routed request) and **`proxy-providers`** (`list=true` loaded via `use:`).
   - Tests **6 multi-format live round-trips** (`core_b64`, `core_surge`, `core_quanx`, `vless_b64`, `vless_surge6`, `vless_xray` → `clash`, with `vless_xray` tested without `&scv=true` to verify native `tlsSettings.allowInsecure`).
   - Stops each `mihomo` instance cleanly before starting the next so ports and logs never collide.

## Mandatory Cleanup & Post-Test Verification

**Every E2E run MUST leave zero test processes running, zero bound test ports, and zero temporary artifacts behind — whether the test passed, failed, or was interrupted.**

### Built-in Automated Cleanup

[`scripts/run_e2e.py`](./scripts/run_e2e.py) guarantees cleanup via `start_new_session=True`, `SIGINT`/`SIGTERM` signal handlers, and a `try`/`finally` block:

1. Sends `SIGTERM` to every spawned process group (`mihomo`, `sing-box`, `subconverter`, optional baseline instance), waits up to 3 seconds, escalates to `SIGKILL` if needed, and reaps all child PIDs.
2. Shuts down the embedded HTTP server and TLS 1.3 REALITY handshake server.
3. Deletes the entire `/tmp/subconv-e2e-*` directory (downloaded binaries, TLS certs/keys, `mihomo-home/`, `work-rs/`, generated configs, logs, and reports) unless `--keep-artifacts` was explicitly passed. **User-supplied external binaries outside `/tmp/subconv-e2e-*` are never deleted.**
4. Runs post-cleanup assertions and prints a `Cleanup Verification` summary confirming `0` tracked PIDs alive, `0` allocated ports listening, and temp workspace removed.

### Mandatory Manual Post-Run Checks

After running the script (and **especially** after a crash, `SIGKILL`, timeout, or `--keep-artifacts` debugging session), run these checks before finishing the task:

```bash
# 1. Confirm no residual E2E test processes remain
pgrep -fa 'subconv-e2e' || echo "OK: no e2e processes running"

# 2. Confirm no temporary E2E workspaces or artifacts remain
ls -d /tmp/subconv-e2e* 2>/dev/null && echo "ERROR: artifacts remain" || echo "OK: temp artifacts cleaned"

# 3. Confirm repository working tree is completely clean (no stray pref.toml, logs, dist/, etc.)
git status --short
```

If step 1 or 2 finds leftovers (for example after `SIGKILL` or `--keep-artifacts`), clean them explicitly and re-run the checks:

```bash
pkill -f 'subconv-e2e' 2>/dev/null || true
sleep 1
rm -rf /tmp/subconv-e2e*
```

> **Safety guardrail:** Only match `subconv-e2e` paths — never run broad `pkill mihomo`, `pkill sing-box`, or `pkill subconverter`, and never delete binaries outside `/tmp/subconv-e2e*`.
