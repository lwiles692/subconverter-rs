# subconverter-rs E2E Test Matrix & Reference

This document details all live proxy nodes, static protocol edge cases, conversion cases, data-plane checks, and troubleshooting tips executed by [`../scripts/run_e2e.py`](../scripts/run_e2e.py).

## 1. Live `sing-box` Inbound Nodes (24 Total)

All 24 nodes bind to ephemeral ports on `127.0.0.1`. `sing-box` routes synthetic `*.test` target domains via `override_address: "127.0.0.1"` so all proxy traffic terminates at the local embedded HTTP `/echo` server.

### Core Protocols (13 Live Nodes)

| Node Name | Inbound Tag | Protocol / Transport | TLS / Obfs / Auth |
| --- | --- | --- | --- |
| `E2E SS AES256` | `in-ss-aes` | Shadowsocks (TCP+UDP) | `aes-256-gcm` |
| `E2E SS ChaCha20` | `in-ss-chacha` | Shadowsocks (TCP+UDP) | `chacha20-ietf-poly1305` |
| `E2E VMess TCP` | `in-vmess-tcp` | VMess / TCP | `alterId=0`, plain |
| `E2E VMess WS` | `in-vmess-ws` | VMess / WebSocket (`/vmws`) | Self-signed TLS (`localhost`) |
| `E2E VMess gRPC` | `in-vmess-grpc` | VMess / gRPC (`vmgrpc`) | Self-signed TLS (`localhost`) |
| `E2E Trojan TCP` | `in-trojan-tcp` | Trojan / TCP | Self-signed TLS (`localhost`) |
| `E2E Trojan WS` | `in-trojan-ws` | Trojan / WebSocket (`/tjws`) | Self-signed TLS (`localhost`) |
| `E2E SOCKS5 Auth` | `in-socks5` | SOCKS5 | Username/password auth |
| `E2E HTTP Auth` | `in-http` | HTTP | Basic auth, plain |
| `E2E HTTPS Auth` | `in-https` | HTTPS | Basic auth + self-signed TLS |
| `E2E Hysteria2 Obfs` | `in-hy2` | Hysteria2 (UDP/QUIC) | `salamander` obfs, `alpn=h3`, TLS |
| `E2E AnyTLS` | `in-anytls` | AnyTLS | Self-signed TLS (`localhost`) |
| `E2E Hysteria1` | `in-hy1` | Hysteria v1 (UDP/QUIC) | `auth_str`, obfs, `alpn=hysteria`, TLS |

### VLESS Protocols (7 Live Nodes)

| Node Name | Inbound Tag | Transport | Security / Flow |
| --- | --- | --- | --- |
| `E2E VLESS TCP TLS` | `in-vless-tcp-tls` | TCP | Self-signed TLS (`e2e.local`) |
| `E2E VLESS Reality` | `in-vless-reality` | TCP | REALITY (dynamic X25519 keypair, `xtls-rprx-vision`, local TLS 1.3 handshake server) |
| `E2E VLESS WS TLS` | `in-vless-ws` | WebSocket (`/vlessws`) | Self-signed TLS (`e2e.local`) |
| `E2E VLESS HTTPUpgrade` | `in-vless-httpupgrade` | HTTPUpgrade (`/vlesshu`) | Self-signed TLS (`Host: e2e.local`) |
| `E2E VLESS gRPC TLS` | `in-vless-grpc` | gRPC (`vlessgrpc`) | Self-signed TLS (`e2e.local`) |
| `E2E VLESS HTTP` | `in-vless-http` | HTTP (`/vlesshttp`) | Plain (`Host: e2e.local`) |
| `E2E VLESS H2 TLS` | `in-vless-h2` | HTTP/2 (`/vlessh2`) | Self-signed TLS (`alpn=h2`, `e2e.local`) |

### Snell Protocols (4 Live Nodes)

| Node Name | Inbound Tag | Version / Mode | PSK / UserKey / Obfs |
| --- | --- | --- | --- |
| `E2E Snell v6 Default` | `in-snell-v6-def` | Snell v6 (`mode: default`) | All-digit 12B PSK (`"123456789012"`), `reuse: true`, `tfo: true` |
| `E2E Snell v6 Unshaped` | `in-snell-v6-unshaped` | Snell v6 (`mode: unshaped`) | Literal `+` PSK (`"e2e+snell6psk123"`), multi-user `userkey: "987654"` (`e2e-u1`) |
| `E2E Snell v6 Raw` | `in-snell-v6-raw` | Snell v6 (`mode: unsafe-raw`) | Quoted/escaped PSK (`snell"key,sp 1\`) |
| `E2E Snell v5 HTTP` | `in-snell-v5-http` | Snell v5 (v4-compat on Sing-Box) | `obfs_mode: http` (`obfs-host=bing.com`, `obfs-uri=/ok?v=5`) |

## 2. Static / Schema-Verified Edge Cases

These entries are included in conversion fixtures to verify parser/exporter correctness without requiring a separate server binary:

- **Snell v3, v4, v5, v6**: `psk`, `version`, `mode` (`default`/`unshaped`/`unsafe-raw`), `userkey`, `reuse=true/false`, `obfs-opts.mode=http` (v6 omits `obfs-opts`; Surge 6 rejects `obfs=tls` on Snell v4/v5), `obfs-opts.host`, `obfs-opts.uri` (omitted on Surfboard), quoted/escaped PSK and `underlying-proxy`, malformed Snell v6 `mode`/version/length rejection (`BAD Snell *`), Potatso `snell://` default `version=4` with RFC 3986 literal `+` PSK, and `Netch://` Snell import (`SnellVersion`, `SnellMode`, `SnellUserKey`, `SnellReuse`, `OBFSUri`).
- **VLESS `httpupgrade` compatibility**: live-tested via Mihomo `network: ws` + `ws-opts.v2ray-http-upgrade: true`, URI, Surge 6, and Xray JSON `httpupgradeSettings`; also verifies third-party Clash `network: httpupgrade` parsing (`STATIC VLESS HTTPUpgradeNet`) and `ws=true, ws-http-upgrade=true` export on Surge 6; skipped on Surge `< 6` and Sing-Box.
- **Scientific-notation `short-id`**: e.g., `1234e5` quoted as string `"1234e5"` in Clash YAML instead of parsed as float.
- **`!!TYPE=VLESS` matcher groups**: verifies `VLESSOnly` group contains only VLESS nodes and excludes Snell nodes.
- **Surge 6 VLESS conformance**: `client-fingerprint=chrome` mapped to `chromium-155`, `safari` mapped to `apple-26`, `skip-cert-verify` omitted on REALITY and non-TLS, invalid combinations skipped.

## 3. Conversion Matrix

| Case | Source Format | Target / Params | Validation |
| --- | --- | --- | --- |
| `core_clash` | Clash YAML (13 core) | `target=clash` | `mihomo -t` |
| `core_b64` | Base64 URI list | `target=clash` | `mihomo -t` + live round-trip |
| `core_surge` | Surge INI | `target=clash` | `mihomo -t` + live round-trip |
| `core_quanx` | Quantumult X | `target=clash` | `mihomo -t` + live round-trip |
| `core_sort_append` | Clash YAML | `target=clash&sort=true&append_type=true` | `mihomo -t` |
| `core_filter_rename` | Clash YAML | `target=clash&include=...&exclude=...&rename=...` | `mihomo -t` + assertions |
| `core_nodelist` | Clash YAML | `target=clash&list=true` | `proxy-providers` live test |
| `core_expand_false` | Clash YAML + INI | `target=clash&expand=false&config=e2e_expand_false.ini` | `mihomo -t` + `rule-providers` live test |
| `core_e2e_rules` | Clash YAML + INI | `target=clash&config=e2e_rules.ini` | `mihomo -t` + 13 live nodes + 6 routing tests |
| `core_clashr` | Clash YAML | `target=clashr` | `mihomo -t` |
| `core_surge4` | Clash YAML | `target=surge&ver=4` | HTTP 200 + non-empty |
| `core_quanx_out` | Clash YAML | `target=quanx` | HTTP 200 + non-empty |
| `core_loon_out` | Clash YAML | `target=loon` | HTTP 200 + non-empty |
| `core_singbox_out` | Clash YAML | `target=singbox` | Valid JSON |
| `core_ss_list` | Clash YAML | `target=ss` | HTTP 200 + `ss://` |
| `core_v2ray_list` | Clash YAML | `target=v2ray` | HTTP 200 + Base64 |
| `core_trojan_list` | Clash YAML | `target=trojan` | HTTP 200 + `trojan://` |
| `core_mixed_list` | Clash YAML | `target=mixed` | HTTP 200 + Base64 |
| `vless_clash` | Clash YAML (7 VLESS + static + Snell) | `target=clash&config=e2e_vless_groups.ini` | `mihomo -t` + 7 live VLESS nodes |
| `vless_b64` | Base64 VLESS URIs | `target=clash` (+ `e2e_clash_base` via INI) | `mihomo -t` + live round-trip |
| `vless_surge6` | Surge 6 INI | `target=clash` (+ `e2e_clash_base` via INI) | `mihomo -t` + live round-trip |
| `vless_xray_json` | Xray JSON outbounds (native `allowInsecure`) | `target=clash` (+ `e2e_clash_base` via INI) | `mihomo -t` + live round-trip |
| `netch_snell` | Netch Snell URIs (v4/v5/v6) | `target=clash` (+ `e2e_clash_base` via INI) | `mihomo -t` + live Snell v6 `reuse: true` round-trip |
| `snell_clash` | Clash YAML (4 live Snell v5/v6 + malformed) | `target=clash` (+ `e2e_clash_base` via INI) | `mihomo -t` + 4 live Snell nodes + invalid-node omission |
| `snell_surge_to_clash` | Surge INI (4 live Snell + `underlying-proxy` + malformed) | `target=clash` (+ `e2e_clash_base` via INI) | `mihomo -t` + 4 live Snell nodes |
| `snell_uri_to_clash` | Plain `snell://` URIs (v6 + literal `+` PSK + default v4) | `target=clash` (+ `e2e_clash_base` via INI) | `mihomo -t` + 3 live Snell nodes |
| `snell_uri_b64_to_clash` | Base64 `snell://` URIs | `target=clash` (+ `e2e_clash_base` via INI) | `mihomo -t` + live Snell v6 round-trip |
| `snell_surge6_out` | Clash YAML (Snell v5/v6 + malformed) | `target=surge&ver=6&config=e2e_surge_base.ini` | Surge 6 `version=6`, `mode=*`, `userkey=987654`, escaped PSK + remote validator |
| `snell_surge_rt_list` | Surge INI (Snell v5/v6 + `underlying-proxy`) | `target=surge&ver=6&list=true` | Quoted `underlying-proxy="Entry, Group"` & escaped PSK assertions |
| `snell_surfboard_out` | Clash YAML (Snell v5/v6) | `target=surfboard&list=true` | Asserts `version=6`, `mode=*`, and omits `reuse=`/`userkey=`/`obfs-uri=` |
| `snell_singbox_out` | Clash YAML (Snell v5/v6) | `target=singbox&list=true` | Valid JSON + `sing-box check` + live `sing-box` 1.14+ client verification |
| `vless_clashr` | Clash YAML (VLESS) | `target=clashr` | `mihomo -t` |
| `vless_surge6_out` | Clash YAML (VLESS + Snell + `httpupgrade`) | `target=surge&ver=6&config=e2e_surge_base.ini` | Surge 6 `ws-http-upgrade=true` & spec assertions + remote validator |
| `vless_b64_surge6_out` | Base64 VLESS URIs (`httpupgrade`, `fp=safari/chrome`) | `target=surge&ver=6&config=e2e_surge_base.ini` | Surge 6 `ws-http-upgrade=true`, `apple-26`, `chromium-155` + remote validator |
| `vless_surge4_skip` | Clash YAML (VLESS + Snell) | `target=surge&ver=4` | Asserts VLESS omitted |
| `vless_singbox_skip` | Clash YAML (VLESS + Snell v3–v5) | `target=singbox` | Valid JSON, asserts VLESS & Snell v3 omitted, Snell v4/v5 exported as `version=4` |
| `vless_v2ray_out` | Clash YAML (VLESS) | `target=v2ray` | HTTP 200 + `vless://` + `type=httpupgrade` after Base64 decode |
| `vless_mixed_out` | Clash YAML (VLESS) | `target=mixed` | HTTP 200 + `vless://` after Base64 decode |

## 4. Routing & Provider Checks

1. `DOMAIN,e2e-proxy.test,Proxy` → HTTP `200`, `sb_delta >= 1`
2. `IP-CIDR,127.0.0.1/32,DIRECT,no-resolve` → HTTP `200`, `sb_delta == 0`
3. `DOMAIN,e2e-reject.test,REJECT` → blocked (non-200 or socket error), `sb_delta == 0`
4. `DOMAIN,e2e-auto.test,Auto` (`url-test`) → HTTP `200`, `sb_delta >= 1`
5. `DOMAIN,e2e-fb.test,Fallback` (`fallback`) → HTTP `200`, `sb_delta >= 1`
6. `DOMAIN,e2e-lb.test,LB` (`load-balance`) → HTTP `200`, `sb_delta >= 1`
7. `rule-providers` (`expand=false`): `GET /providers/rules` contains `e2e_custom`, and `http://e2e-provider.test:<port>/echo` returns `200` with `sb_delta >= 1`
8. `proxy-providers` (`list=true`): loaded via `use:`, `http://e2e-proxy.test:<port>/echo` returns `200` with `sb_delta >= 1`

## 5. Multi-Format Live Round-Trips & `sing-box` Client Verification

Each `mihomo` round-trip format is converted by `subconverter`, validated with `mihomo -t`, loaded into `mihomo`, and verified with live HTTP + SOCKS5 echo traffic hitting the matching `sing-box` inbound tag:

- `core_b64 -> clash` (`E2E AnyTLS`, `E2E Hysteria2 Obfs`, `E2E SOCKS5 Auth`)
- `core_surge -> clash` (`E2E SOCKS5 Auth`)
- `core_quanx -> clash` (`E2E AnyTLS`)
- `vless_b64 -> clash` (`E2E VLESS Reality`, `E2E VLESS WS TLS`, `E2E VLESS HTTPUpgrade`, `E2E VLESS gRPC TLS`)
- `vless_surge6 -> clash` (`E2E VLESS Reality`, `E2E VLESS WS TLS`, `E2E VLESS HTTPUpgrade`, `E2E VLESS gRPC TLS`)
- `vless_xray -> clash` (TCP TLS, Reality, WS TLS, HTTPUpgrade, gRPC TLS matched by inbound port — without `&scv=true`)
- `snell_clash -> clash` (`E2E Snell v6 Default`, `E2E Snell v6 Unshaped`, `E2E Snell v6 Raw`, `E2E Snell v5 HTTP`)
- `snell_surge_to_clash -> clash` (`E2E Snell v6 Default`, `E2E Snell v6 Unshaped`, `E2E Snell v6 Raw`, `E2E Snell v5 HTTP`)
- `snell_uri_to_clash -> clash` (`E2E Snell v6 Default`, `E2E Snell v6 Unshaped`, `E2E Snell v5 HTTP` via Potatso default `version=4`)
- `snell_uri_b64_to_clash -> clash` (`E2E Snell v6 Unshaped`)
- `netch_snell -> clash` (`E2E Snell v6 Netch` with `SnellReuse: true` + `SnellUserKey: "987654"`)

Additionally, Phase 3f loads `snell_singbox_out` (`target=singbox&list=true`) into a live **`sing-box` 1.14+ client** (`sing-box check` + `sing-box run`) and verifies HTTP + SOCKS5 echo traffic across all 4 Snell outbounds (`v6 default`, `v6 unshaped` + `[e2e-u1]` `userkey`, `v6 unsafe-raw` with escaped PSK, and `v5->v4` HTTP obfs) against the live `sing-box` server.

## 6. Surge 6 Official Validator Notes

- Endpoint: `POST https://services.nssurge.com/v1/config/validate`
- Payload: raw Surge profile text with `Content-Type: text/plain; charset=utf-8` and `User-Agent: curl/8.5.0` (default Python `urllib` UA may trigger HTTP 403).
- Offline / network errors are logged as `SKIP` (non-fatal); if the service responds with `{"valid": false, ...}`, the test **fails**.
- Use `--no-surge-validate` for strictly offline environments.

## 7. Baseline Parity Diffing (`--compare-bin`)

Pass `--compare-bin /path/to/other/subconverter` to launch a second isolated instance on its own ephemeral port and print side-by-side HTTP status codes and unified diff line counts for every conversion case. Useful when comparing against the legacy C++ build or a prior release commit.

## 8. Troubleshooting

- **GitHub API rate limit while downloading `mihomo`/`sing-box`**: export `GH_TOKEN` / `GITHUB_TOKEN`, or pass `--mihomo-bin` and `--singbox-bin`.
- **`mihomo -t` fails on `01_clash_from_clash` with GeoIP error**: verify outbound network access to download `Country.mmdb` into `<tmp>/mihomo-home`, or inspect `<tmp>/mihomo-*.log` by re-running with `--keep-artifacts` (remember to remove `/tmp/subconv-e2e-*` when done).
- **Leftover processes or temp dirs after `SIGKILL`**:
  ```bash
  pkill -f 'subconv-e2e' 2>/dev/null || true
  rm -rf /tmp/subconv-e2e*
  pgrep -fa 'subconv-e2e' || echo "OK"
  ```
