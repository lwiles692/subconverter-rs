#!/usr/bin/env python3
"""Self-contained end-to-end test runner for subconverter-rs.

Spins up an isolated localhost-only topology (sing-box with 24 live proxy
inbounds covering core protocols, 7 VLESS transports, and Snell v5/v6 modes,
TLS 1.3 REALITY dummy server, HTTP echo/subscription/ruleset server, staged
subconverter instance, and ephemeral mihomo / sing-box client instances),
verifies multi-format conversions, Surge 6 validation, live HTTP/SOCKS5
traffic, routing rules, rule/proxy providers, and multi-format round-trips,
then unconditionally terminates all spawned process groups and deletes the
temp workspace.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import gzip
import http.client
import json
import os
import platform
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ECHO_TOKEN = "subconv-e2e-ok"
TEST_UUID = "11111111-2222-3333-4444-555555555555"
REALITY_SHORT_ID = "0123456789abcdef"
SYNTH_DOMAINS = [
    "e2e-proxy.test",
    "e2e-provider.test",
    "e2e-prov-suffix.test",
    "e2e-auto.test",
    "e2e-fb.test",
    "e2e-lb.test",
    "e2e-vless.test",
    "e2e-snell.test",
    "e2e-sb-snell-def.test",
    "e2e-sb-snell-unsh.test",
    "e2e-sb-snell-raw.test",
    "e2e-sb-snell-v4.test",
]


def log(msg: str) -> None:
    print(f"[e2e] {msg}", flush=True)


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def b64_url(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def is_port_listening(port: int, udp: bool = False) -> bool:
    if udp:
        # Cannot reliably probe an arbitrary UDP listener without protocol bytes;
        # we verify UDP listeners via process liveness instead.
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.25)
        try:
            s.connect(("127.0.0.1", port))
            return True
        except OSError:
            return False


class RealityDummyServer:
    """Minimal local TLS 1.3 server serving the self-signed cert for REALITY."""

    def __init__(self, port: int, cert_path: Path, key_path: Path) -> None:
        self.port = port
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(64)
        self._sock.settimeout(0.2)
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._ctx.set_alpn_protocols(["h2", "http/1.1"])
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._clients: List[threading.Thread] = []

    def start(self) -> None:
        self._thread.start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            with self._ctx.wrap_socket(conn, server_side=True) as tls_conn:
                try:
                    tls_conn.recv(1024)
                except OSError:
                    pass
                try:
                    tls_conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                except OSError:
                    pass
        except OSError:
            try:
                conn.close()
            except OSError:
                pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()
            self._clients = [c for c in self._clients if c.is_alive()] + [t]

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        for t in list(self._clients):
            t.join(timeout=0.5)


class LocalFixtureServer:
    """Embedded HTTP server for echo checks, subscriptions, INI configs, and rules."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.routes: Dict[str, Tuple[str, str]] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                if path == "/echo":
                    body = json.dumps(
                        {"ok": True, "token": ECHO_TOKEN, "host": self.headers.get("Host", "")}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if path == "/generate_204":
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                entry = outer.routes.get(path)
                if entry is not None:
                    ctype, text = entry
                    body = text.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b"not found"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class E2EEnv:
    """Tracks temp workspace, ports, servers, and process groups for strict cleanup."""

    def __init__(self, keep_artifacts: bool = False) -> None:
        self.keep_artifacts = keep_artifacts
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="subconv-e2e-"))
        self.allocated_tcp_ports: List[int] = []
        self.allocated_udp_ports: List[int] = []
        self._used_ports: set[int] = set()
        self._procs: Dict[str, Tuple[subprocess.Popen[bytes], int]] = {}
        self._log_handles: Dict[str, object] = {}
        self._http_server: Optional[LocalFixtureServer] = None
        self._reality_server: Optional[RealityDummyServer] = None
        self._cleaned = False

    def alloc_port(self, udp: bool = False) -> int:
        kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
        for _ in range(100):
            with socket.socket(socket.AF_INET, kind) as s:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])
            if port not in self._used_ports:
                self._used_ports.add(port)
                if udp:
                    self.allocated_udp_ports.append(port)
                else:
                    self.allocated_tcp_ports.append(port)
                return port
        raise RuntimeError("Failed to allocate unique ephemeral port")

    def spawn(
        self,
        name: str,
        cmd: Sequence[str],
        cwd: Path,
        log_path: Path,
    ) -> subprocess.Popen[bytes]:
        self.stop_proc(name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(log_path, "wb")
        proc = subprocess.Popen(
            list(cmd),
            cwd=str(cwd),
            stdout=fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pgid = proc.pid
        self._procs[name] = (proc, pgid)
        self._log_handles[name] = fh
        return proc

    def stop_proc(self, name: str) -> Optional[int]:
        alive_pid: Optional[int] = None
        item = self._procs.pop(name, None)
        if item is not None:
            proc, pgid = item
            if proc.poll() is None:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        alive_pid = proc.pid
        fh = self._log_handles.pop(name, None)
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        return alive_pid

    def cleanup(self) -> Dict[str, object]:
        if self._cleaned:
            return {"already_cleaned": True}
        self._cleaned = True

        # 1. Stop all spawned process groups.
        alive_pids: List[int] = []
        for name in list(self._procs.keys()):
            pid = self.stop_proc(name)
            if pid is not None:
                alive_pids.append(pid)

        # 2. Stop embedded servers.
        if self._http_server is not None:
            try:
                self._http_server.stop()
            except Exception:
                pass
            self._http_server = None
        if self._reality_server is not None:
            try:
                self._reality_server.stop()
            except Exception:
                pass
            self._reality_server = None

        # 3. Verify zero allocated TCP ports remain bound.
        still_listening: List[int] = []
        for _ in range(10):
            still_listening = [p for p in self.allocated_tcp_ports if is_port_listening(p)]
            if not still_listening:
                break
            time.sleep(0.1)

        # 4. Delete temporary workspace unless explicitly preserved.
        removed = False
        if not self.keep_artifacts and self.tmp_dir.exists():
            shutil.rmtree(self.tmp_dir, ignore_errors=False)
            removed = not self.tmp_dir.exists()
        elif self.keep_artifacts:
            removed = False

        summary: Dict[str, object] = {
            "alive_pids": alive_pids,
            "still_listening_tcp": still_listening,
            "tmp_dir": str(self.tmp_dir),
            "tmp_dir_removed": removed,
            "keep_artifacts": self.keep_artifacts,
        }
        return summary


def detect_platform_arch() -> Tuple[str, str]:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    os_name = "darwin" if sys_name == "darwin" else "linux"
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        raise RuntimeError(f"Unsupported architecture for auto-download: {sys_name}/{machine}")
    return os_name, arch


def github_get_json(url: str, timeout: int) -> dict:
    headers = {
        "User-Agent": "subconverter-e2e/1.0",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 403 and shutil.which("gh") and url.startswith("https://api.github.com/"):
            api_path = url.removeprefix("https://api.github.com/")
            raw = subprocess.check_output(["gh", "api", api_path], text=True, timeout=timeout)
            return json.loads(raw)
        raise


def download_file(url: str, dest: Path, timeout: int) -> None:
    headers = {"User-Agent": "subconverter-e2e/1.0"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token and "github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=max(timeout, 60)) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out)


def resolve_subconverter_bin(repo_root: Path, explicit: Optional[str], release: bool) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"subconverter binary not found: {p}")
        return p
    cmd = ["cargo", "build", "--locked"]
    if release:
        cmd.append("--release")
    log(f"Building subconverter: {' '.join(cmd)}")
    subprocess.run(cmd, cwd=str(repo_root), check=True)
    profile = "release" if release else "debug"
    bin_path = repo_root / "target" / profile / "subconverter"
    if not bin_path.is_file():
        raise FileNotFoundError(f"Built binary not found: {bin_path}")
    return bin_path


def resolve_mihomo_bin(env: E2EEnv, explicit: Optional[str], timeout: int) -> Path:
    for cand in (explicit, os.environ.get("MIHOMO_BIN"), shutil.which("mihomo")):
        if cand:
            p = Path(cand).expanduser().resolve()
            if p.is_file():
                return p
    os_name, arch = detect_platform_arch()
    log(f"Downloading latest mihomo ({os_name}-{arch}) into temp workspace...")
    rel = github_get_json("https://api.github.com/repos/MetaCubeX/mihomo/releases/latest", timeout)
    tag = rel["tag_name"]
    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    candidates = [
        f"mihomo-{os_name}-{arch}-compatible-{tag}.gz",
        f"mihomo-{os_name}-{arch}-{tag}.gz",
        f"mihomo-{os_name}-{arch}-v1-{tag}.gz",
    ]
    asset_name = next((c for c in candidates if c in assets), None)
    if asset_name is None:
        raise RuntimeError(f"No matching mihomo asset for {os_name}-{arch} ({tag})")
    bin_dir = env.tmp_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    gz_path = bin_dir / asset_name
    out_bin = bin_dir / "mihomo"
    download_file(assets[asset_name], gz_path, timeout)
    with gzip.open(gz_path, "rb") as src, open(out_bin, "wb") as dst:
        shutil.copyfileobj(src, dst)
    gz_path.unlink(missing_ok=True)
    os.chmod(out_bin, 0o755)
    return out_bin


def resolve_singbox_bin(env: E2EEnv, explicit: Optional[str], timeout: int) -> Path:
    for cand in (explicit, os.environ.get("SINGBOX_BIN"), shutil.which("sing-box")):
        if cand:
            p = Path(cand).expanduser().resolve()
            if p.is_file():
                return p
    os_name, arch = detect_platform_arch()
    log(f"Downloading latest sing-box ({os_name}-{arch}) into temp workspace...")
    rel = github_get_json("https://api.github.com/repos/SagerNet/sing-box/releases/latest", timeout)
    tag = rel["tag_name"]
    ver = tag.lstrip("v")
    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    asset_name = f"sing-box-{ver}-{os_name}-{arch}.tar.gz"
    if asset_name not in assets:
        raise RuntimeError(f"No matching sing-box asset {asset_name} in release {tag}")
    bin_dir = env.tmp_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    tgz_path = bin_dir / asset_name
    out_bin = bin_dir / "sing-box"
    download_file(assets[asset_name], tgz_path, timeout)
    with tarfile.open(tgz_path, "r:gz") as tf:
        member = next((m for m in tf.getmembers() if m.isfile() and m.name.endswith("/sing-box")), None)
        if member is None:
            raise RuntimeError("sing-box binary not found inside archive")
        extracted = tf.extractfile(member)
        assert extracted is not None
        with open(out_bin, "wb") as dst:
            shutil.copyfileobj(extracted, dst)
    tgz_path.unlink(missing_ok=True)
    os.chmod(out_bin, 0o755)
    return out_bin


def generate_tls_cert(cert_dir: Path) -> Tuple[Path, Path]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,DNS:e2e.local,IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert_path, key_path


def generate_reality_keypair(singbox_bin: Path) -> Tuple[str, str]:
    out = subprocess.check_output([str(singbox_bin), "generate", "reality-keypair"], text=True)
    priv_m = re.search(r"PrivateKey:\s*(\S+)", out)
    pub_m = re.search(r"PublicKey:\s*(\S+)", out)
    if not priv_m or not pub_m:
        raise RuntimeError(f"Unexpected reality-keypair output:\n{out}")
    return priv_m.group(1), pub_m.group(1)


def wait_for_tcp(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if is_port_listening(port):
            return
        time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for TCP port {port} on 127.0.0.1")


def wait_for_http_ok(url: str, contains: str = "", timeout: float = 15.0) -> str:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                if resp.status == 200 and (not contains or contains in body):
                    return body
                last_err = f"status={resp.status} body={body[:120]!r}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {url}: {last_err}")


def http_get(url: str, timeout: int) -> Tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def write_pref_toml(
    work_dir: Path,
    listen_port: int,
    mihomo_http: int,
    mihomo_socks: int,
    mihomo_api: int,
) -> None:
    example = (work_dir / "pref.example.toml").read_text(encoding="utf-8")
    text = example
    replacements = [
        (r'(?m)^enable_insert\s*=.*$', 'enable_insert = false'),
        (r'(?m)^proxy_config\s*=.*$', 'proxy_config = "NONE"'),
        (r'(?m)^proxy_ruleset\s*=.*$', 'proxy_ruleset = "NONE"'),
        (r'(?m)^proxy_subscription\s*=.*$', 'proxy_subscription = "NONE"'),
        (r'(?m)^managed_config_prefix\s*=.*$', f'managed_config_prefix = "http://127.0.0.1:{listen_port}"'),
        (r'(?m)^listen\s*=.*$', 'listen = "127.0.0.1"'),
        (r'(?m)^port\s*=.*$', f'port = {listen_port}'),
        (r'(?m)^update_ruleset_on_request\s*=.*$', 'update_ruleset_on_request = false'),
        (r'(?m)^skip_failed_links\s*=.*$', 'skip_failed_links = true'),
        (r'(?m)^log_level\s*=.*$', 'log_level = "info"'),
    ]
    for pat, repl in replacements:
        text, count = re.subn(pat, repl, text)
        if count == 0:
            raise RuntimeError(f"Expected key matching {pat} not found in pref.example.toml")

    def replace_global(src: str, key: str, value: str) -> str:
        pat = rf'(key = "{re.escape(key)}"\s*\nvalue = ")[^"]*(")'
        updated, count = re.subn(pat, rf"\g<1>{value}\g<2>", src)
        if count == 0:
            raise RuntimeError(f"Expected template global {key} not found in pref.example.toml")
        return updated

    text = replace_global(text, "clash.http_port", str(mihomo_http))
    text = replace_global(text, "clash.socks_port", str(mihomo_socks))
    text = replace_global(text, "clash.allow_lan", "false")
    text = replace_global(text, "clash.external_controller", f"127.0.0.1:{mihomo_api}")
    (work_dir / "pref.toml").write_text(text, encoding="utf-8")


def stage_subconverter(
    env: E2EEnv,
    name: str,
    repo_root: Path,
    bin_path: Path,
    sub_port: int,
    mihomo_http: int,
    mihomo_socks: int,
    mihomo_api: int,
) -> Path:
    work_dir = env.tmp_dir / name
    shutil.copytree(repo_root / "base", work_dir)
    for stale in ("pref.ini", "pref.yml", "pref.toml"):
        (work_dir / stale).unlink(missing_ok=True)
    clash_base = (
        f"port: {mihomo_http}\n"
        f"socks-port: {mihomo_socks}\n"
        "allow-lan: false\n"
        "mode: rule\n"
        "log-level: info\n"
        f"external-controller: 127.0.0.1:{mihomo_api}\n"
    )
    (work_dir / "base" / "e2e_clash_base.yml").write_text(clash_base, encoding="utf-8")
    (work_dir / "base" / "e2e_surge_base.conf").write_text(
        "[General]\nloglevel = notify\n", encoding="utf-8"
    )
    write_pref_toml(work_dir, sub_port, mihomo_http, mihomo_socks, mihomo_api)
    env.spawn(name, [str(bin_path), "-f", str(work_dir / "pref.toml")], work_dir, env.tmp_dir / f"{name}.log")
    ver = wait_for_http_ok(f"http://127.0.0.1:{sub_port}/version", contains="subconverter v", timeout=12.0)
    log(f"Started {name} on 127.0.0.1:{sub_port} ({ver.strip()})")
    return work_dir


def build_singbox_config(
    log_path: Path,
    ports: Dict[str, int],
    cert_path: Path,
    key_path: Path,
    reality_priv: str,
    reality_hs_port: int,
) -> dict:
    tls_local = {
        "enabled": True,
        "server_name": "localhost",
        "certificate_path": str(cert_path),
        "key_path": str(key_path),
    }
    tls_vless = {
        "enabled": True,
        "server_name": "e2e.local",
        "certificate_path": str(cert_path),
        "key_path": str(key_path),
    }
    inbounds = [
        {"type": "shadowsocks", "tag": "in-ss-aes", "listen": "127.0.0.1", "listen_port": ports["ss_aes"], "method": "aes-256-gcm", "password": "testpassword123"},
        {"type": "shadowsocks", "tag": "in-ss-chacha", "listen": "127.0.0.1", "listen_port": ports["ss_chacha"], "method": "chacha20-ietf-poly1305", "password": "testpassword456"},
        {"type": "vmess", "tag": "in-vmess-tcp", "listen": "127.0.0.1", "listen_port": ports["vmess_tcp"], "users": [{"uuid": TEST_UUID, "alterId": 0}]},
        {"type": "vmess", "tag": "in-vmess-ws", "listen": "127.0.0.1", "listen_port": ports["vmess_ws"], "users": [{"uuid": TEST_UUID, "alterId": 0}], "tls": dict(tls_local), "transport": {"type": "ws", "path": "/vmws"}},
        {"type": "vmess", "tag": "in-vmess-grpc", "listen": "127.0.0.1", "listen_port": ports["vmess_grpc"], "users": [{"uuid": TEST_UUID, "alterId": 0}], "tls": dict(tls_local), "transport": {"type": "grpc", "service_name": "vmgrpc"}},
        {"type": "trojan", "tag": "in-trojan-tcp", "listen": "127.0.0.1", "listen_port": ports["trojan_tcp"], "users": [{"password": "trojanpass123"}], "tls": dict(tls_local)},
        {"type": "trojan", "tag": "in-trojan-ws", "listen": "127.0.0.1", "listen_port": ports["trojan_ws"], "users": [{"password": "trojanwspass"}], "tls": dict(tls_local), "transport": {"type": "ws", "path": "/tjws"}},
        {"type": "socks", "tag": "in-socks5", "listen": "127.0.0.1", "listen_port": ports["socks5"], "users": [{"username": "suser", "password": "spass"}]},
        {"type": "http", "tag": "in-http", "listen": "127.0.0.1", "listen_port": ports["http"], "users": [{"username": "huser", "password": "hpass"}]},
        {"type": "http", "tag": "in-https", "listen": "127.0.0.1", "listen_port": ports["https"], "users": [{"username": "hsuser", "password": "hspass"}], "tls": dict(tls_local)},
        {"type": "hysteria2", "tag": "in-hy2", "listen": "127.0.0.1", "listen_port": ports["hy2"], "up_mbps": 100, "down_mbps": 200, "obfs": {"type": "salamander", "password": "obfspass"}, "users": [{"password": "hy2password"}], "tls": {**tls_local, "alpn": ["h3"]}},
        {"type": "anytls", "tag": "in-anytls", "listen": "127.0.0.1", "listen_port": ports["anytls"], "users": [{"password": "anytlspass"}], "tls": dict(tls_local)},
        {"type": "hysteria", "tag": "in-hy1", "listen": "127.0.0.1", "listen_port": ports["hy1"], "up_mbps": 100, "down_mbps": 200, "obfs": "hy1obfs", "users": [{"auth_str": "hy1auth"}], "tls": {**tls_local, "alpn": ["hysteria"]}},
        {"type": "vless", "tag": "in-vless-tcp-tls", "listen": "127.0.0.1", "listen_port": ports["vless_tcp_tls"], "users": [{"uuid": TEST_UUID}], "tls": dict(tls_vless)},
        {
            "type": "vless",
            "tag": "in-vless-reality",
            "listen": "127.0.0.1",
            "listen_port": ports["vless_reality"],
            "users": [{"uuid": TEST_UUID, "flow": "xtls-rprx-vision"}],
            "tls": {
                "enabled": True,
                "server_name": "e2e.local",
                "reality": {
                    "enabled": True,
                    "handshake": {"server": "127.0.0.1", "server_port": reality_hs_port},
                    "private_key": reality_priv,
                    "short_id": [REALITY_SHORT_ID],
                },
            },
        },
        {"type": "vless", "tag": "in-vless-ws", "listen": "127.0.0.1", "listen_port": ports["vless_ws"], "users": [{"uuid": TEST_UUID}], "tls": dict(tls_vless), "transport": {"type": "ws", "path": "/vlessws"}},
        {"type": "vless", "tag": "in-vless-httpupgrade", "listen": "127.0.0.1", "listen_port": ports["vless_httpupgrade"], "users": [{"uuid": TEST_UUID}], "tls": dict(tls_vless), "transport": {"type": "httpupgrade", "host": "e2e.local", "path": "/vlesshu"}},
        {"type": "vless", "tag": "in-vless-grpc", "listen": "127.0.0.1", "listen_port": ports["vless_grpc"], "users": [{"uuid": TEST_UUID}], "tls": dict(tls_vless), "transport": {"type": "grpc", "service_name": "vlessgrpc"}},
        {"type": "vless", "tag": "in-vless-http", "listen": "127.0.0.1", "listen_port": ports["vless_http"], "users": [{"uuid": TEST_UUID}], "transport": {"type": "http", "path": "/vlesshttp", "host": ["e2e.local"]}},
        {"type": "vless", "tag": "in-vless-h2", "listen": "127.0.0.1", "listen_port": ports["vless_h2"], "users": [{"uuid": TEST_UUID}], "tls": {**tls_vless, "alpn": ["h2"]}, "transport": {"type": "http", "path": "/vlessh2", "host": ["e2e.local"]}},
        {"type": "snell", "tag": "in-snell-v6-def", "listen": "127.0.0.1", "listen_port": ports["snell_v6_def"], "version": 6, "psk": "123456789012", "mode": "default"},
        {"type": "snell", "tag": "in-snell-v6-unshaped", "listen": "127.0.0.1", "listen_port": ports["snell_v6_unshaped"], "version": 6, "psk": "e2e+snell6psk123", "mode": "unshaped", "users": [{"name": "e2e-u1", "userkey": "987654"}]},
        {"type": "snell", "tag": "in-snell-v6-raw", "listen": "127.0.0.1", "listen_port": ports["snell_v6_raw"], "version": 6, "psk": 'snell"key,sp 1\\', "mode": "unsafe-raw"},
        {"type": "snell", "tag": "in-snell-v5-http", "listen": "127.0.0.1", "listen_port": ports["snell_v5_http"], "version": 5, "psk": "snellv5httppass", "obfs_mode": "http"},
    ]
    return {
        "log": {"level": "info", "output": str(log_path), "timestamp": False},
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "rules": [
                {
                    "domain": SYNTH_DOMAINS,
                    "action": "route",
                    "outbound": "direct",
                    "override_address": "127.0.0.1",
                },
                {
                    "domain_suffix": ["e2e-prov-suffix.test"],
                    "action": "route",
                    "outbound": "direct",
                    "override_address": "127.0.0.1",
                },
            ]
        },
    }


def register_fixtures(http_srv: LocalFixtureServer, p: Dict[str, int], reality_pub: str) -> None:
    echo_port = http_srv.port
    core_clash = f"""proxies:
  - {{name: E2E SS AES256, server: 127.0.0.1, port: {p['ss_aes']}, type: ss, cipher: aes-256-gcm, password: testpassword123, udp: true}}
  - {{name: E2E SS ChaCha20, server: 127.0.0.1, port: {p['ss_chacha']}, type: ss, cipher: chacha20-ietf-poly1305, password: testpassword456, udp: true}}
  - {{name: E2E VMess TCP, server: 127.0.0.1, port: {p['vmess_tcp']}, type: vmess, uuid: {TEST_UUID}, alterId: 0, cipher: auto, tls: false, udp: true}}
  - {{name: E2E VMess WS, server: 127.0.0.1, port: {p['vmess_ws']}, type: vmess, uuid: {TEST_UUID}, alterId: 0, cipher: auto, tls: true, skip-cert-verify: true, servername: localhost, network: ws, ws-opts: {{path: /vmws, headers: {{Host: localhost}}}}, udp: true}}
  - {{name: E2E VMess gRPC, server: 127.0.0.1, port: {p['vmess_grpc']}, type: vmess, uuid: {TEST_UUID}, alterId: 0, cipher: auto, tls: true, skip-cert-verify: true, servername: localhost, network: grpc, grpc-opts: {{grpc-service-name: vmgrpc}}, udp: true}}
  - {{name: E2E Trojan TCP, server: 127.0.0.1, port: {p['trojan_tcp']}, type: trojan, password: trojanpass123, sni: localhost, skip-cert-verify: true, udp: true}}
  - {{name: E2E Trojan WS, server: 127.0.0.1, port: {p['trojan_ws']}, type: trojan, password: trojanwspass, sni: localhost, skip-cert-verify: true, network: ws, ws-opts: {{path: /tjws, headers: {{Host: localhost}}}}, udp: true}}
  - {{name: E2E SOCKS5 Auth, server: 127.0.0.1, port: {p['socks5']}, type: socks5, username: suser, password: spass, udp: true}}
  - {{name: E2E HTTP Auth, server: 127.0.0.1, port: {p['http']}, type: http, username: huser, password: hpass, tls: false}}
  - {{name: E2E HTTPS Auth, server: 127.0.0.1, port: {p['https']}, type: http, username: hsuser, password: hspass, tls: true, skip-cert-verify: true}}
  - {{name: E2E Hysteria2 Obfs, server: 127.0.0.1, port: {p['hy2']}, type: hysteria2, up: 100, down: 200, password: hy2password, obfs: salamander, obfs-password: obfspass, sni: localhost, skip-cert-verify: true, alpn: [h3]}}
  - {{name: E2E AnyTLS, server: 127.0.0.1, port: {p['anytls']}, type: anytls, password: anytlspass, sni: localhost, skip-cert-verify: true, udp: true}}
  - {{name: E2E Hysteria1, server: 127.0.0.1, port: {p['hy1']}, type: hysteria, up: 100 Mbps, down: 200 Mbps, auth-str: hy1auth, obfs: hy1obfs, sni: localhost, skip-cert-verify: true, alpn: [hysteria]}}
"""
    core_uris = "\n".join([
        f"ss://{b64_url('aes-256-gcm:testpassword123')}@127.0.0.1:{p['ss_aes']}#E2E%20SS%20AES256",
        f"hy2://hy2password@127.0.0.1:{p['hy2']}?sni=localhost&insecure=1&obfs=salamander&obfs-password=obfspass#E2E%20Hysteria2%20Obfs",
        f"anytls://anytlspass@127.0.0.1:{p['anytls']}?sni=localhost&insecure=1#E2E%20AnyTLS",
        f"socks://{b64_url('suser:spass@127.0.0.1:' + str(p['socks5']))}#E2E%20SOCKS5%20Auth",
    ])
    core_surge = f"""[Proxy]
E2E SOCKS5 Auth = socks5, 127.0.0.1, {p['socks5']}, username=suser, password=spass
"""
    core_quanx = f"""anytls=127.0.0.1:{p['anytls']}, password=anytlspass, over-tls=true, tls-host=localhost, tls-verification=false, tag=E2E AnyTLS
"""

    vless_clash = f"""proxies:
  - {{name: E2E VLESS TCP TLS, server: 127.0.0.1, port: {p['vless_tcp_tls']}, type: vless, uuid: {TEST_UUID}, tls: true, skip-cert-verify: true, servername: e2e.local, client-fingerprint: chrome}}
  - {{name: E2E VLESS Reality, server: 127.0.0.1, port: {p['vless_reality']}, type: vless, uuid: {TEST_UUID}, tls: true, flow: xtls-rprx-vision, servername: e2e.local, client-fingerprint: chrome, reality-opts: {{public-key: "{reality_pub}", short-id: "{REALITY_SHORT_ID}"}}}}
  - {{name: E2E VLESS WS TLS, server: 127.0.0.1, port: {p['vless_ws']}, type: vless, uuid: {TEST_UUID}, tls: true, skip-cert-verify: true, servername: e2e.local, network: ws, ws-opts: {{path: /vlessws, headers: {{Host: e2e.local}}}}}}
  - {{name: E2E VLESS HTTPUpgrade, server: 127.0.0.1, port: {p['vless_httpupgrade']}, type: vless, uuid: {TEST_UUID}, tls: true, skip-cert-verify: true, servername: e2e.local, network: ws, ws-opts: {{path: /vlesshu, headers: {{Host: e2e.local}}, v2ray-http-upgrade: true}}}}
  - {{name: E2E VLESS gRPC TLS, server: 127.0.0.1, port: {p['vless_grpc']}, type: vless, uuid: {TEST_UUID}, tls: true, skip-cert-verify: true, servername: e2e.local, network: grpc, grpc-opts: {{grpc-service-name: vlessgrpc}}}}
  - {{name: E2E VLESS HTTP, server: 127.0.0.1, port: {p['vless_http']}, type: vless, uuid: {TEST_UUID}, tls: false, network: http, http-opts: {{method: GET, path: [/vlesshttp], headers: {{Host: [e2e.local]}}}}}}
  - {{name: E2E VLESS H2 TLS, server: 127.0.0.1, port: {p['vless_h2']}, type: vless, uuid: {TEST_UUID}, tls: true, skip-cert-verify: true, servername: e2e.local, network: h2, h2-opts: {{path: /vlessh2, host: [e2e.local]}}}}
  - {{name: STATIC VLESS SciSID, server: sci.example.com, port: 443, type: vless, uuid: {TEST_UUID}, tls: true, flow: xtls-rprx-vision, servername: sni.example.com, client-fingerprint: chrome, reality-opts: {{public-key: "{reality_pub}", short-id: "1234e5"}}}}
  - {{name: STATIC VLESS HTTPUpgradeNet, server: hu.example.com, port: 443, type: vless, uuid: {TEST_UUID}, tls: true, skip-cert-verify: true, servername: hu.example.com, network: httpupgrade, ws-opts: {{path: /up, headers: {{Host: hu.example.com}}}}}}
  - {{name: STATIC Snell v3, server: sn3.example.com, port: 6160, type: snell, psk: "123456", version: 3, obfs-opts: {{mode: http, host: obfs.example.com}}}}
  - {{name: STATIC Snell v4, server: sn4.example.com, port: 6161, type: snell, psk: "987654", version: 4, reuse: true, obfs-opts: {{mode: http, host: obfs.example.com, uri: "/ping?v=4"}}}}
  - {{name: STATIC Snell v5, server: sn5.example.com, port: 6162, type: snell, psk: snellpass5, version: 5, reuse: false, obfs-opts: {{mode: http, host: obfs.example.com, uri: /check}}}}
"""
    vless_uris = "\n".join([
        f"vless://{TEST_UUID}@127.0.0.1:{p['vless_reality']}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=e2e.local&fp=chrome&pbk={urllib.parse.quote(reality_pub, safe='')}&sid={REALITY_SHORT_ID}&type=tcp#E2E%20VLESS%20Reality",
        f"vless://{TEST_UUID}@127.0.0.1:{p['vless_ws']}?encryption=none&security=tls&sni=e2e.local&allowInsecure=1&type=ws&host=e2e.local&path=%2Fvlessws#E2E%20VLESS%20WS%20TLS",
        f"vless://{TEST_UUID}@127.0.0.1:{p['vless_httpupgrade']}?encryption=none&security=tls&sni=e2e.local&allowInsecure=1&type=httpupgrade&host=e2e.local&path=%2Fvlesshu#E2E%20VLESS%20HTTPUpgrade",
        f"vless://{TEST_UUID}@127.0.0.1:{p['vless_grpc']}?encryption=none&security=tls&sni=e2e.local&allowInsecure=1&type=grpc&serviceName=vlessgrpc#E2E%20VLESS%20gRPC%20TLS",
        f"vless://{TEST_UUID}@hu.example.com:443?encryption=none&security=tls&sni=hu.example.com&fp=safari&type=httpupgrade&host=hu.example.com&path=%2Fup#STATIC%20VLESS%20HTTPUpgrade",
    ])
    vless_surge6 = f"""[Proxy]
E2E VLESS Reality = vless, 127.0.0.1, {p['vless_reality']}, username={TEST_UUID}, flow=xtls-rprx-vision, reality-public-key={reality_pub}, reality-short-id={REALITY_SHORT_ID}, sni=e2e.local, client-fingerprint=chromium-155
E2E VLESS WS TLS = vless, 127.0.0.1, {p['vless_ws']}, username={TEST_UUID}, tls=true, sni=e2e.local, ws=true, ws-path=/vlessws, ws-headers=Host:e2e.local, skip-cert-verify=true
E2E VLESS HTTPUpgrade = vless, 127.0.0.1, {p['vless_httpupgrade']}, username={TEST_UUID}, tls=true, sni=e2e.local, ws=true, ws-http-upgrade=true, ws-path=/vlesshu, ws-headers=Host:e2e.local, skip-cert-verify=true
E2E VLESS gRPC TLS = vless, 127.0.0.1, {p['vless_grpc']}, username={TEST_UUID}, tls=true, sni=e2e.local, grpc=true, grpc-service-name=vlessgrpc, skip-cert-verify=true
STATIC VLESS HTTPUpgrade = vless, hu.example.com, 443, username={TEST_UUID}, tls=true, sni=hu.example.com, ws=true, ws-http-upgrade=true, ws-path=/up, ws-headers=Host:hu.example.com
"""
    vless_xray = json.dumps({
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "xray-tcp-tls",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": p["vless_tcp_tls"], "users": [{"id": TEST_UUID, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "e2e.local", "allowInsecure": True, "fingerprint": "chrome"}},
            },
            {
                "protocol": "vless",
                "tag": "xray-reality",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": p["vless_reality"], "users": [{"id": TEST_UUID, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "e2e.local", "publicKey": reality_pub, "shortId": REALITY_SHORT_ID, "fingerprint": "chrome"}},
            },
            {
                "protocol": "vless",
                "tag": "xray-ws",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": p["vless_ws"], "users": [{"id": TEST_UUID, "encryption": "none"}]}]},
                "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "e2e.local", "allowInsecure": True}, "wsSettings": {"path": "/vlessws", "headers": {"Host": "e2e.local"}}},
            },
            {
                "protocol": "vless",
                "tag": "xray-httpupgrade",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": p["vless_httpupgrade"], "users": [{"id": TEST_UUID, "encryption": "none"}]}]},
                "streamSettings": {"network": "httpupgrade", "security": "tls", "tlsSettings": {"serverName": "e2e.local", "allowInsecure": True}, "httpupgradeSettings": {"path": "/vlesshu", "host": "e2e.local"}},
            },
            {
                "protocol": "vless",
                "tag": "xray-grpc",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": p["vless_grpc"], "users": [{"id": TEST_UUID, "encryption": "none"}]}]},
                "streamSettings": {"network": "grpc", "security": "tls", "tlsSettings": {"serverName": "e2e.local", "allowInsecure": True}, "grpcSettings": {"serviceName": "vlessgrpc"}},
            },
        ]
    })
    snell_raw_psk_escaped = r'snell\"key,sp 1\\'
    snell_clash = (
        "proxies:\n"
        f'  - {{name: E2E Snell v6 Default, server: 127.0.0.1, port: {p["snell_v6_def"]}, type: snell, psk: "123456789012", version: 6, mode: default, reuse: true, udp: true, tfo: true}}\n'
        f'  - {{name: E2E Snell v6 Unshaped, server: 127.0.0.1, port: {p["snell_v6_unshaped"]}, type: snell, psk: "e2e+snell6psk123", userkey: "987654", version: 6, mode: " UNSHAPED ", reuse: false, udp: true, fast-open: true}}\n'
        f'  - {{name: E2E Snell v6 Raw, server: 127.0.0.1, port: {p["snell_v6_raw"]}, type: snell, psk: "{snell_raw_psk_escaped}", version: 6, mode: unsafe-raw, obfs-opts: {{mode: none, host: ignored.test}}}}\n'
        f'  - {{name: E2E Snell v5 HTTP, server: 127.0.0.1, port: {p["snell_v5_http"]}, type: snell, psk: snellv5httppass, version: 5, reuse: true, udp: true, obfs-opts: {{mode: http, host: bing.com, uri: "/ok?v=5"}}}}\n'
        '  - {name: STATIC Snell v3, server: sn3.example.com, port: 6160, type: snell, psk: "123456", version: 3, udp: true, obfs-opts: {mode: http, host: obfs.example.com}}\n'
        '  - {name: BAD Snell v6 ShortPSK, server: bad.example.com, port: 6160, type: snell, psk: "short123456", version: 6}\n'
        '  - {name: BAD Snell v6 Obfs, server: bad.example.com, port: 6160, type: snell, psk: "123456789012", version: 6, obfs-opts: {mode: http, host: bing.com}}\n'
        '  - {name: BAD Snell v6 BadMode, server: bad.example.com, port: 6160, type: snell, psk: "123456789012", version: 6, mode: fast}\n'
        '  - {name: BAD Snell Ver7, server: bad.example.com, port: 6160, type: snell, psk: "123456789012", version: 7}\n'
        '  - {name: BAD Snell BadVer, server: bad.example.com, port: 6160, type: snell, psk: "123456789012", version: -1}\n'
    )
    snell_surge = (
        "[Proxy]\n"
        f'E2E Snell v6 Default = snell, 127.0.0.1, {p["snell_v6_def"]}, psk=123456789012, version="6", mode="default", reuse=true, udp-relay=true, underlying-proxy="Entry, Group"\n'
        f'E2E Snell v6 Unshaped = snell, 127.0.0.1, {p["snell_v6_unshaped"]}, psk=e2e+snell6psk123, version=6, mode=unshaped, reuse=false, userkey="987654", udp-relay=true\n'
        f'E2E Snell v6 Raw = snell, 127.0.0.1, {p["snell_v6_raw"]}, psk="{snell_raw_psk_escaped}", version=6, mode=unsafe-raw\n'
        f'E2E Snell v5 HTTP = snell, 127.0.0.1, {p["snell_v5_http"]}, psk=snellv5httppass, version=5, obfs=http, obfs-host=bing.com, obfs-uri=/ok?v=5, reuse=true\n'
        f'BAD Snell Surge Ver = snell, 127.0.0.1, {p["snell_v6_def"]}, psk=123456789012, version=abc\n'
    )
    snell_uris = "\n".join([
        f"snell://123456789012@127.0.0.1:{p['snell_v6_def']}?version=6&mode=default&reuse=true&udp=1#E2E%20Snell%20v6%20Default",
        f"snell://e2e+snell6psk123@127.0.0.1:{p['snell_v6_unshaped']}?version=6&mode=unshaped&userkey=987654&reuse=false&udp=1#E2E%20Snell%20v6%20Unshaped",
        f"snell://snellv5httppass@127.0.0.1:{p['snell_v5_http']}?obfs=http&obfs-host=bing.com&obfs-uri=/ok?a=1#E2E%20Snell%20v5%20HTTP",
        f"snell://badverpsk12345@127.0.0.1:{p['snell_v6_def']}?version=abc#BAD%20Snell%20URI%20Ver",
    ])
    netch_snell = "\n".join([
        "Netch://" + b64(json.dumps({
            "Remark": "Netch Snell v4", "Hostname": "sn4.example.com", "Port": 6161,
            "Type": "Snell", "Password": "snellpass4", "SnellVersion": 4, "SnellReuse": True,
            "OBFS": "http", "Host": "obfs.example.com", "OBFSUri": "/ping?v=4",
        })),
        "Netch://" + b64(json.dumps({
            "Remark": "Netch Snell v5", "Hostname": "sn5.example.com", "Port": 6162,
            "Type": "Snell", "Password": "snellpass5", "SnellVersion": 5, "SnellReuse": False,
            "OBFS": "http", "Host": "obfs.example.com", "OBFSUri": "/check",
        })),
        "Netch://" + b64(json.dumps({
            "Remark": "E2E Snell v6 Netch", "Hostname": "127.0.0.1", "Port": p["snell_v6_unshaped"],
            "Type": "Snell", "Password": "e2e+snell6psk123", "SnellVersion": 6,
            "SnellMode": " unshaped ", "SnellUserKey": "987654", "SnellReuse": True,
            "EnableUDP": True,
        })),
    ])

    e2e_rules_ini = f"""[custom]
clash_rule_base=base/e2e_clash_base.yml
enable_rule_generator=true
overwrite_original_rules=true
custom_proxy_group=Proxy`select`[]Auto`[]Fallback`[]LB`.*
custom_proxy_group=Auto`url-test`(E2E SS AES256|E2E Trojan TCP|E2E SOCKS5 Auth)`http://e2e-proxy.test:{echo_port}/echo`300,,100
custom_proxy_group=Fallback`fallback`(E2E SS ChaCha20|E2E VMess TCP)`http://e2e-proxy.test:{echo_port}/echo`300
custom_proxy_group=LB`load-balance`(E2E HTTP Auth|E2E AnyTLS)`http://e2e-proxy.test:{echo_port}/echo`300,,consistent-hashing
ruleset=Proxy,[]DOMAIN,e2e-proxy.test
ruleset=DIRECT,[]IP-CIDR,127.0.0.1/32,no-resolve
ruleset=REJECT,[]DOMAIN,e2e-reject.test
ruleset=Auto,[]DOMAIN,e2e-auto.test
ruleset=Fallback,[]DOMAIN,e2e-fb.test
ruleset=LB,[]DOMAIN,e2e-lb.test
ruleset=Proxy,[]FINAL
"""
    e2e_expand_false_ini = f"""[custom]
clash_rule_base=base/e2e_clash_base.yml
enable_rule_generator=true
overwrite_original_rules=true
custom_proxy_group=Proxy`select`.*
ruleset=e2e_custom,http://127.0.0.1:{echo_port}/rules/e2e_custom.list
ruleset=Proxy,[]FINAL
"""
    # Map the custom rule group directly to Proxy so routed hits go through sing-box.
    e2e_expand_false_ini = e2e_expand_false_ini.replace(
        "ruleset=e2e_custom,", "ruleset=Proxy,"
    )
    e2e_vless_groups_ini = """[custom]
clash_rule_base=base/e2e_clash_base.yml
enable_rule_generator=true
overwrite_original_rules=true
custom_proxy_group=VLESSOnly`select`!!TYPE=VLESS
custom_proxy_group=AllProxy`select`.*
ruleset=AllProxy,[]FINAL
"""
    e2e_minimal_clash_ini = """[custom]
clash_rule_base=base/e2e_clash_base.yml
enable_rule_generator=true
overwrite_original_rules=true
custom_proxy_group=Proxy`select`.*
ruleset=Proxy,[]FINAL
"""
    e2e_surge_base_ini = """[custom]
surge_rule_base=base/e2e_surge_base.conf
enable_rule_generator=true
overwrite_original_rules=true
custom_proxy_group=Proxy`select`.*
ruleset=Proxy,[]FINAL
"""
    e2e_custom_list = "DOMAIN,e2e-provider.test\nDOMAIN-SUFFIX,e2e-prov-suffix.test\n"

    http_srv.routes = {
        "/sub/core_clash.yaml": ("text/yaml; charset=utf-8", core_clash),
        "/sub/core_b64.txt": ("text/plain; charset=utf-8", b64(core_uris)),
        "/sub/core_surge.conf": ("text/plain; charset=utf-8", core_surge),
        "/sub/core_quanx.txt": ("text/plain; charset=utf-8", core_quanx),
        "/sub/vless_clash.yaml": ("text/yaml; charset=utf-8", vless_clash),
        "/sub/vless_b64.txt": ("text/plain; charset=utf-8", b64(vless_uris)),
        "/sub/vless_surge6.conf": ("text/plain; charset=utf-8", vless_surge6),
        "/sub/vless_xray.json": ("application/json; charset=utf-8", vless_xray),
        "/sub/snell_clash.yaml": ("text/yaml; charset=utf-8", snell_clash),
        "/sub/snell_surge.conf": ("text/plain; charset=utf-8", snell_surge),
        "/sub/snell_uris.txt": ("text/plain; charset=utf-8", snell_uris),
        "/sub/snell_uris_b64.txt": ("text/plain; charset=utf-8", b64(snell_uris)),
        "/sub/netch_snell.txt": ("text/plain; charset=utf-8", netch_snell),
        "/cfg/e2e_rules.ini": ("text/plain; charset=utf-8", e2e_rules_ini),
        "/cfg/e2e_expand_false.ini": ("text/plain; charset=utf-8", e2e_expand_false_ini),
        "/cfg/e2e_vless_groups.ini": ("text/plain; charset=utf-8", e2e_vless_groups_ini),
        "/cfg/e2e_minimal_clash.ini": ("text/plain; charset=utf-8", e2e_minimal_clash_ini),
        "/cfg/e2e_surge_base.ini": ("text/plain; charset=utf-8", e2e_surge_base_ini),
        "/rules/e2e_custom.list": ("text/plain; charset=utf-8", e2e_custom_list),
    }


def mihomo_test(mihomo_bin: Path, mihomo_home: Path, cfg_path: Path) -> Tuple[bool, str]:
    proc = subprocess.run(
        [str(mihomo_bin), "-t", "-d", str(mihomo_home), "-f", str(cfg_path)],
        capture_output=True,
        text=True,
        timeout=45,
    )
    msg = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, msg


def singbox_check(singbox_bin: Path, cfg_path: Path) -> Tuple[bool, str]:
    proc = subprocess.run(
        [str(singbox_bin), "check", "-c", str(cfg_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    msg = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, msg


def clash_api_select(api_port: int, group: str, node: str, timeout: int) -> int:
    q_group = urllib.parse.quote(group, safe="")
    payload = json.dumps({"name": node}).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=timeout)
    try:
        conn.request("PUT", f"/proxies/{q_group}", body=payload, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def clash_api_get_json(api_port: int, path: str, timeout: int) -> dict:
    conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {}
    finally:
        conn.close()


def clash_api_delay(api_port: int, node: str, echo_url: str, timeout: int) -> Optional[int]:
    q_node = urllib.parse.quote(node, safe="")
    q_url = urllib.parse.quote(echo_url, safe="")
    try:
        data = clash_api_get_json(api_port, f"/proxies/{q_node}/delay?timeout=5000&url={q_url}", timeout)
        val = data.get("delay")
        return int(val) if isinstance(val, (int, float)) else None
    except Exception:
        return None


def http_proxy_get(proxy_port: int, target_host: str, target_port: int, path: str, timeout: int) -> Tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"http://{target_host}:{target_port}{path}",
            headers={"Host": f"{target_host}:{target_port}", "Connection": "close"},
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("unexpected EOF from SOCKS5 proxy")
        buf.extend(chunk)
    return bytes(buf)


def socks5_http_get(socks_port: int, target_host: str, target_port: int, path: str, timeout: int) -> Tuple[int, str]:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        # RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
        sock.sendall(b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method != 0:
            raise OSError(f"SOCKS5 greeting rejected: ver={ver} method={method}")
        host_b = target_host.encode("ascii")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", target_port))
        hdr = _recv_exact(sock, 4)
        if hdr[1] != 0:
            raise OSError(f"SOCKS5 connect failed: rep={hdr[1]}")
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(sock, 6)
        elif atyp == 3:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln + 2)
        elif atyp == 4:
            _recv_exact(sock, 18)
        req = f"GET {path} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nConnection: close\r\n\r\n"
        sock.sendall(req.encode("ascii"))
        data = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
    raw = data.decode("utf-8", errors="replace")
    head, _, body = raw.partition("\r\n\r\n")
    status_line = head.splitlines()[0] if head else ""
    parts = status_line.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return code, body


def count_inbound_hits(log_path: Path, tag: str) -> int:
    if not log_path.exists():
        return 0
    tag_marker = f"[{tag}]: "
    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        return sum(1 for line in fh if tag_marker in line and "inbound connection " in line)


def count_total_inbound_hits(log_path: Path) -> int:
    if not log_path.exists():
        return 0
    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        return sum(1 for line in fh if "]: " in line and "inbound connection " in line)


def validate_surge6_remote(content: str, timeout: int) -> Tuple[str, str]:
    req = urllib.request.Request(
        "https://services.nssurge.com/v1/config/validate",
        data=content.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "text/plain; charset=utf-8",
            "User-Agent": "curl/8.5.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return "SKIP", f"validator unreachable: {exc}"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return "FAIL", f"invalid JSON from validator: {raw[:200]}"
    if data.get("valid") is True:
        return "PASS", raw
    return "FAIL", raw


def start_mihomo(
    env: E2EEnv,
    mihomo_bin: Path,
    mihomo_home: Path,
    cfg_path: Path,
    api_port: int,
    log_name: str,
) -> None:
    env.spawn(
        "mihomo",
        [str(mihomo_bin), "-d", str(mihomo_home), "-f", str(cfg_path)],
        mihomo_home,
        env.tmp_dir / f"{log_name}.log",
    )
    wait_for_http_ok(f"http://127.0.0.1:{api_port}/version", timeout=15.0)


def probe_node(
    api_port: int,
    http_port: int,
    socks_port: int,
    singbox_log: Path,
    group: str,
    node: str,
    inbound_tag: str,
    target_host: str,
    echo_port: int,
    timeout: int,
) -> Dict[str, object]:
    before = count_inbound_hits(singbox_log, inbound_tag)
    sel_status = clash_api_select(api_port, group, node, timeout)
    errs: List[str] = []
    try:
        http_code, http_body = http_proxy_get(http_port, target_host, echo_port, "/echo", timeout)
    except Exception as exc:
        http_code, http_body = 0, ""
        errs.append(f"http:{exc}")
    try:
        socks_code, socks_body = socks5_http_get(socks_port, target_host, echo_port, "/echo", timeout)
    except Exception as exc:
        socks_code, socks_body = 0, ""
        errs.append(f"socks:{exc}")
    delay = clash_api_delay(api_port, node, f"http://{target_host}:{echo_port}/echo", timeout)
    time.sleep(0.15)
    after = count_inbound_hits(singbox_log, inbound_tag)
    delta = after - before
    ok = (
        sel_status == 204
        and http_code == 200
        and ECHO_TOKEN in http_body
        and socks_code == 200
        and ECHO_TOKEN in socks_body
        and delta >= 2
    )
    res: Dict[str, object] = {
        "node": node,
        "inbound": inbound_tag,
        "sel": sel_status,
        "http_ok": http_code == 200 and ECHO_TOKEN in http_body,
        "socks_ok": socks_code == 200 and ECHO_TOKEN in socks_body,
        "delay_ms": delay,
        "sb_delta": delta,
        "ok": ok,
    }
    if errs:
        res["err"] = "; ".join(errs)
    return res


def run_suite(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[4]
    if not (repo_root / "Cargo.toml").is_file() or not (repo_root / "base").is_dir():
        raise RuntimeError(f"Invalid repository root (expected Cargo.toml and base/): {repo_root}")

    env = E2EEnv(keep_artifacts=args.keep_artifacts)
    failures: List[str] = []

    def _sig_handler(signum: int, _frame: object) -> None:
        log(f"Received signal {signum}; cleaning up...")
        env.cleanup()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    try:
        sub_bin = resolve_subconverter_bin(repo_root, args.bin, args.release)
        mihomo_bin = resolve_mihomo_bin(env, args.mihomo_bin, args.timeout)
        singbox_bin = resolve_singbox_bin(env, args.singbox_bin, args.timeout)
        compare_bin = Path(args.compare_bin).expanduser().resolve() if args.compare_bin else None
        if compare_bin is not None and not compare_bin.is_file():
            raise FileNotFoundError(f"compare binary not found: {compare_bin}")

        mihomo_ver = subprocess.check_output([str(mihomo_bin), "-v"], text=True).splitlines()[0]
        singbox_ver = subprocess.check_output([str(singbox_bin), "version"], text=True).splitlines()[0]
        log(f"Workspace: {env.tmp_dir}")
        log(f"Binaries: mihomo={mihomo_ver} | sing-box={singbox_ver}")

        cert_path, key_path = generate_tls_cert(env.tmp_dir / "certs")
        reality_priv, reality_pub = generate_reality_keypair(singbox_bin)

        # Allocate ephemeral ports for all services and 24 proxy inbounds.
        echo_port = env.alloc_port()
        reality_hs_port = env.alloc_port()
        sub_port = env.alloc_port()
        cmp_port = env.alloc_port() if compare_bin else 0
        mihomo_http = env.alloc_port()
        mihomo_socks = env.alloc_port()
        mihomo_api = env.alloc_port()
        sb_client_mixed = env.alloc_port()

        proxy_ports = {
            "ss_aes": env.alloc_port(),
            "ss_chacha": env.alloc_port(),
            "vmess_tcp": env.alloc_port(),
            "vmess_ws": env.alloc_port(),
            "vmess_grpc": env.alloc_port(),
            "trojan_tcp": env.alloc_port(),
            "trojan_ws": env.alloc_port(),
            "socks5": env.alloc_port(),
            "http": env.alloc_port(),
            "https": env.alloc_port(),
            "hy2": env.alloc_port(udp=True),
            "anytls": env.alloc_port(),
            "hy1": env.alloc_port(udp=True),
            "vless_tcp_tls": env.alloc_port(),
            "vless_reality": env.alloc_port(),
            "vless_ws": env.alloc_port(),
            "vless_httpupgrade": env.alloc_port(),
            "vless_grpc": env.alloc_port(),
            "vless_http": env.alloc_port(),
            "vless_h2": env.alloc_port(),
            "snell_v6_def": env.alloc_port(),
            "snell_v6_unshaped": env.alloc_port(),
            "snell_v6_raw": env.alloc_port(),
            "snell_v5_http": env.alloc_port(),
        }

        # Start embedded TLS 1.3 dummy server + HTTP fixture server.
        env._reality_server = RealityDummyServer(reality_hs_port, cert_path, key_path)
        env._reality_server.start()
        env._http_server = LocalFixtureServer(echo_port)
        register_fixtures(env._http_server, proxy_ports, reality_pub)
        env._http_server.start()
        wait_for_tcp(echo_port, 5.0)
        wait_for_tcp(reality_hs_port, 5.0)

        # Start sing-box with all 24 live proxy nodes.
        singbox_log = env.tmp_dir / "singbox.log"
        singbox_cfg = env.tmp_dir / "singbox-server.json"
        singbox_cfg.write_text(
            json.dumps(
                build_singbox_config(
                    singbox_log, proxy_ports, cert_path, key_path, reality_priv, reality_hs_port
                ),
                indent=2,
            ),
            encoding="utf-8",
        )
        env.spawn("sing-box", [str(singbox_bin), "run", "-c", str(singbox_cfg)], env.tmp_dir, env.tmp_dir / "singbox-stdout.log")
        for key, port in proxy_ports.items():
            if key not in ("hy1", "hy2"):
                wait_for_tcp(port, 10.0)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if singbox_log.exists() and "sing-box started" in singbox_log.read_text(encoding="utf-8", errors="replace"):
                break
            time.sleep(0.1)
        log("Started sing-box with 24 live proxy inbounds")

        # Start isolated subconverter (and optional baseline).
        stage_subconverter(env, "work-rs", repo_root, sub_bin, sub_port, mihomo_http, mihomo_socks, mihomo_api)
        if compare_bin:
            stage_subconverter(env, "work-cmp", repo_root, compare_bin, cmp_port, mihomo_http, mihomo_socks, mihomo_api)

        out_dir = env.tmp_dir / "outputs"
        out_dir.mkdir(parents=True, exist_ok=True)
        mihomo_home = env.tmp_dir / "mihomo-home"
        mihomo_home.mkdir(parents=True, exist_ok=True)

        def q(val: str) -> str:
            return urllib.parse.quote(val, safe="")

        fx = f"http://127.0.0.1:{echo_port}"
        cases: List[Tuple[str, str, str]] = [
            ("core_clash", f"target=clash&url={q(f'{fx}/sub/core_clash.yaml')}", "yaml"),
            ("core_b64", f"target=clash&url={q(f'{fx}/sub/core_b64.txt')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("core_surge", f"target=clash&url={q(f'{fx}/sub/core_surge.conf')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("core_quanx", f"target=clash&url={q(f'{fx}/sub/core_quanx.txt')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("core_sort_append", f"target=clash&url={q(f'{fx}/sub/core_clash.yaml')}&sort=true&append_type=true&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("core_filter_rename", f"target=clash&url={q(f'{fx}/sub/core_clash.yaml')}&include={q('SS|AnyTLS')}&exclude={q('ChaCha')}&rename={q('E2E@RENAMED')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("core_nodelist", f"target=clash&url={q(f'{fx}/sub/core_clash.yaml')}&list=true", "yaml"),
            ("core_expand_false", f"target=clash&url={q(f'{fx}/sub/core_clash.yaml')}&expand=false&config={q(f'{fx}/cfg/e2e_expand_false.ini')}", "yaml"),
            ("core_e2e_rules", f"target=clash&url={q(f'{fx}/sub/core_clash.yaml')}&config={q(f'{fx}/cfg/e2e_rules.ini')}", "yaml"),
            ("core_clashr", f"target=clashr&url={q(f'{fx}/sub/core_clash.yaml')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("core_surge4", f"target=surge&ver=4&url={q(f'{fx}/sub/core_clash.yaml')}", "conf"),
            ("core_quanx_out", f"target=quanx&url={q(f'{fx}/sub/core_clash.yaml')}", "txt"),
            ("core_loon_out", f"target=loon&url={q(f'{fx}/sub/core_clash.yaml')}", "conf"),
            ("core_singbox_out", f"target=singbox&url={q(f'{fx}/sub/core_clash.yaml')}", "json"),
            ("core_ss_list", f"target=ss&url={q(f'{fx}/sub/core_clash.yaml')}", "txt"),
            ("core_v2ray_list", f"target=v2ray&url={q(f'{fx}/sub/core_clash.yaml')}", "txt"),
            ("core_trojan_list", f"target=trojan&url={q(f'{fx}/sub/core_clash.yaml')}", "txt"),
            ("core_mixed_list", f"target=mixed&url={q(f'{fx}/sub/core_clash.yaml')}", "txt"),
            ("vless_clash", f"target=clash&url={q(f'{fx}/sub/vless_clash.yaml')}&config={q(f'{fx}/cfg/e2e_vless_groups.ini')}", "yaml"),
            ("vless_b64", f"target=clash&url={q(f'{fx}/sub/vless_b64.txt')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("vless_surge6", f"target=clash&url={q(f'{fx}/sub/vless_surge6.conf')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("vless_xray_json", f"target=clash&url={q(f'{fx}/sub/vless_xray.json')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("snell_clash", f"target=clash&url={q(f'{fx}/sub/snell_clash.yaml')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("snell_surge_to_clash", f"target=clash&url={q(f'{fx}/sub/snell_surge.conf')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("snell_uri_to_clash", f"target=clash&url={q(f'{fx}/sub/snell_uris.txt')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("snell_uri_b64_to_clash", f"target=clash&url={q(f'{fx}/sub/snell_uris_b64.txt')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("netch_snell", f"target=clash&url={q(f'{fx}/sub/netch_snell.txt')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("vless_clashr", f"target=clashr&url={q(f'{fx}/sub/vless_clash.yaml')}&config={q(f'{fx}/cfg/e2e_minimal_clash.ini')}", "yaml"),
            ("vless_surge6_out", f"target=surge&ver=6&url={q(f'{fx}/sub/vless_clash.yaml')}&config={q(f'{fx}/cfg/e2e_surge_base.ini')}", "conf"),
            ("vless_b64_surge6_out", f"target=surge&ver=6&url={q(f'{fx}/sub/vless_b64.txt')}&config={q(f'{fx}/cfg/e2e_surge_base.ini')}", "conf"),
            ("snell_surge6_out", f"target=surge&ver=6&url={q(f'{fx}/sub/snell_clash.yaml')}&config={q(f'{fx}/cfg/e2e_surge_base.ini')}", "conf"),
            ("snell_surge_rt_list", f"target=surge&ver=6&list=true&url={q(f'{fx}/sub/snell_surge.conf')}", "conf"),
            ("snell_surfboard_out", f"target=surfboard&url={q(f'{fx}/sub/snell_clash.yaml')}&config={q(f'{fx}/cfg/e2e_surge_base.ini')}", "conf"),
            ("vless_surge4_skip", f"target=surge&ver=4&url={q(f'{fx}/sub/vless_clash.yaml')}&config={q(f'{fx}/cfg/e2e_surge_base.ini')}", "conf"),
            ("vless_singbox_skip", f"target=singbox&url={q(f'{fx}/sub/vless_clash.yaml')}", "json"),
            ("snell_singbox_out", f"target=singbox&list=true&url={q(f'{fx}/sub/snell_clash.yaml')}", "json"),
            ("vless_v2ray_out", f"target=v2ray&url={q(f'{fx}/sub/vless_clash.yaml')}", "txt"),
            ("vless_mixed_out", f"target=mixed&url={q(f'{fx}/sub/vless_clash.yaml')}", "txt"),
        ]

        log(f"Phase 2: Running {len(cases)} conversion cases...")
        outputs: Dict[str, Path] = {}
        parity_summary: List[str] = []
        for name, query, ext in cases:
            code, body = http_get(f"http://127.0.0.1:{sub_port}/sub?{query}", args.timeout)
            path = out_dir / f"{name}.{ext}"
            path.write_text(body, encoding="utf-8")
            outputs[name] = path
            if code != 200 or not body.strip():
                failures.append(f"Conversion {name}: HTTP {code}, len={len(body)}")
            if compare_bin:
                c_code, c_body = http_get(f"http://127.0.0.1:{cmp_port}/sub?{query}", args.timeout)
                diff_lines = len(list(difflib.unified_diff(c_body.splitlines(), body.splitlines())))
                parity_summary.append(f"{name}: cmp={c_code} rs={code} diff_lines={diff_lines}")

        # Static & format-specific assertions.
        filter_txt = outputs["core_filter_rename"].read_text(encoding="utf-8")
        if "RENAMED SS AES256" not in filter_txt or "RENAMED AnyTLS" not in filter_txt or "ChaCha" in filter_txt:
            failures.append("core_filter_rename assertion failed")

        vless_clash_txt = outputs["vless_clash"].read_text(encoding="utf-8")
        for token in ('short-id: "1234e5"', "reuse: true", "reuse: false", 'uri: "/ping?v=4"', "uri: /check", "v2ray-http-upgrade: true", "STATIC VLESS HTTPUpgradeNet"):
            if token not in vless_clash_txt:
                failures.append(f"vless_clash missing expected token: {token}")
        vless_only_section = vless_clash_txt.split("name: VLESSOnly", 1)[-1].split("name: AllProxy", 1)[0]
        if "STATIC Snell" in vless_only_section or "E2E VLESS Reality" not in vless_only_section:
            failures.append("!!TYPE=VLESS group assertion failed")

        netch_txt = outputs["netch_snell"].read_text(encoding="utf-8")
        for token in ("Netch Snell v4", "Netch Snell v5", "E2E Snell v6 Netch", 'userkey: "987654"', "mode: unshaped", "reuse: true"):
            if token not in netch_txt:
                failures.append(f"netch_snell missing expected token: {token}")

        snell_clash_txt = outputs["snell_clash"].read_text(encoding="utf-8")
        for token in ('psk: "123456789012"', 'userkey: "987654"', "mode: default", "mode: unshaped", "mode: unsafe-raw", "udp: true"):
            if token not in snell_clash_txt:
                failures.append(f"snell_clash missing expected token: {token}")
        if "BAD Snell" in snell_clash_txt:
            failures.append("snell_clash emitted invalid Snell v6/version node")

        snell_surge6_txt = outputs["snell_surge6_out"].read_text(encoding="utf-8")
        for token in ("version=6", "mode=default", "mode=unshaped", "mode=unsafe-raw", r'psk="snell\"key,sp 1\\"'):
            if token not in snell_surge6_txt:
                failures.append(f"snell_surge6_out missing expected token: {token}")
        if "userkey=" in snell_surge6_txt or "BAD Snell" in snell_surge6_txt:
            failures.append("snell_surge6_out leaked userkey or invalid Snell node")

        snell_rt_txt = outputs["snell_surge_rt_list"].read_text(encoding="utf-8")
        for token in ('underlying-proxy="Entry, Group"', r'psk="snell\"key,sp 1\\"'):
            if token not in snell_rt_txt:
                failures.append(f"snell_surge_rt_list missing expected token: {token}")
        if "BAD Snell" in snell_rt_txt:
            failures.append("snell_surge_rt_list emitted malformed Snell node")

        snell_sb_txt = outputs["snell_surfboard_out"].read_text(encoding="utf-8")
        for token in ("version=6", "mode=unshaped", "mode=unsafe-raw"):
            if token not in snell_sb_txt:
                failures.append(f"snell_surfboard_out missing expected token: {token}")
        for forbidden in ("reuse=", "userkey=", "obfs-uri=", "BAD Snell"):
            if forbidden in snell_sb_txt:
                failures.append(f"snell_surfboard_out unexpectedly emitted {forbidden}")

        surge6_txt = outputs["vless_surge6_out"].read_text(encoding="utf-8")
        for token in ("client-fingerprint=chromium-155", "ws-http-upgrade=true", "version=4", "version=5"):
            if token not in surge6_txt:
                failures.append(f"vless_surge6_out missing expected token: {token}")
        for line in surge6_txt.splitlines():
            if "reality-public-key=" in line and "skip-cert-verify=" in line:
                failures.append(f"vless_surge6_out emitted skip-cert-verify on REALITY line: {line}")

        surge6_b64_txt = outputs["vless_b64_surge6_out"].read_text(encoding="utf-8")
        for token in ("ws-http-upgrade=true", "client-fingerprint=apple-26", "client-fingerprint=chromium-155"):
            if token not in surge6_b64_txt:
                failures.append(f"vless_b64_surge6_out missing expected token: {token}")
        for line in surge6_b64_txt.splitlines():
            if "reality-public-key=" in line and "skip-cert-verify=" in line:
                failures.append(f"vless_b64_surge6_out emitted skip-cert-verify on REALITY line: {line}")

        surge4_txt = outputs["vless_surge4_skip"].read_text(encoding="utf-8")
        if "= vless," in surge4_txt:
            failures.append("vless_surge4_skip unexpectedly emitted VLESS node")

        snell_sb_outbounds: List[dict] = []
        for jcase in ("core_singbox_out", "vless_singbox_skip", "snell_singbox_out"):
            try:
                parsed = json.loads(outputs[jcase].read_text(encoding="utf-8"))
                obs = parsed.get("outbounds", [])
                if jcase == "vless_singbox_skip":
                    types = {o.get("type") for o in obs}
                    snell_obs = {o.get("tag"): o for o in obs if o.get("type") == "snell"}
                    if "vless" in types:
                        failures.append(f"vless_singbox_skip emitted unsupported VLESS outbound: {types}")
                    if "STATIC Snell v3" in snell_obs:
                        failures.append("vless_singbox_skip unexpectedly emitted Snell v3")
                    for expected_tag in ("STATIC Snell v4", "STATIC Snell v5"):
                        if expected_tag not in snell_obs or snell_obs[expected_tag].get("version") != 4:
                            failures.append(f"vless_singbox_skip missing mapped Snell v4 outbound {expected_tag}: {snell_obs}")
                elif jcase == "snell_singbox_out":
                    snell_sb_outbounds = obs
                    by_tag = {o.get("tag"): o for o in obs}
                    expected_tags = {"E2E Snell v6 Default", "E2E Snell v6 Unshaped", "E2E Snell v6 Raw", "E2E Snell v5 HTTP"}
                    if set(by_tag.keys()) != expected_tags:
                        failures.append(f"snell_singbox_out tag mismatch: got={set(by_tag.keys())} expected={expected_tags}")
                    else:
                        if by_tag["E2E Snell v6 Unshaped"].get("userkey") != "987654" or by_tag["E2E Snell v6 Unshaped"].get("mode") != "unshaped":
                            failures.append(f"snell_singbox_out v6 unshaped mismatch: {by_tag['E2E Snell v6 Unshaped']}")
                        if by_tag["E2E Snell v6 Raw"].get("psk") != 'snell"key,sp 1\\':
                            failures.append(f"snell_singbox_out v6 raw PSK mismatch: {by_tag['E2E Snell v6 Raw']}")
                        if by_tag["E2E Snell v5 HTTP"].get("version") != 4 or by_tag["E2E Snell v5 HTTP"].get("obfs_mode") != "http":
                            failures.append(f"snell_singbox_out v5->v4 mismatch: {by_tag['E2E Snell v5 HTTP']}")
            except Exception as exc:
                failures.append(f"{jcase} invalid JSON: {exc}")

        for bcase in ("core_v2ray_list", "core_mixed_list", "vless_v2ray_out", "vless_mixed_out"):
            decoded = base64.b64decode(outputs[bcase].read_text(encoding="utf-8").strip()).decode("utf-8", errors="replace")
            if bcase.startswith("vless_") and "vless://" not in decoded:
                failures.append(f"{bcase} decoded output missing vless://")
            if bcase == "vless_v2ray_out" and ("type=httpupgrade" not in decoded or "path=%2Fvlesshu" not in decoded or "host=e2e.local" not in decoded):
                failures.append("vless_v2ray_out decoded output missing httpupgrade path/host params")

        # mihomo -t validation on all Clash/ClashR configs (except nodelist fragment).
        clash_check_cases = [name for name, _, ext in cases if ext == "yaml" and name != "core_nodelist"]
        for name in clash_check_cases:
            ok, msg = mihomo_test(mihomo_bin, mihomo_home, outputs[name])
            if not ok:
                failures.append(f"mihomo -t failed for {name}: {msg}")
        log(f"mihomo -t validated {len(clash_check_cases)} Clash configs")

        # Optional remote Surge 6 official validator check.
        if not args.no_surge_validate:
            for sname, stext in (
                ("vless_surge6_out", surge6_txt),
                ("vless_b64_surge6_out", surge6_b64_txt),
                ("snell_surge6_out", snell_surge6_txt),
            ):
                surge_val_status, surge_val_msg = validate_surge6_remote(stext, args.timeout)
                log(f"Surge 6 official validator ({sname}): {surge_val_status} ({surge_val_msg})")
                if surge_val_status == "FAIL":
                    failures.append(f"Surge 6 validator rejected {sname}: {surge_val_msg}")

        # Phase 3: Live mihomo data-plane verification.
        log("Phase 3a: Live core 13 nodes + 6 routing/policy-group tests...")
        start_mihomo(env, mihomo_bin, mihomo_home, outputs["core_e2e_rules"], mihomo_api, "mihomo-core")
        core_nodes = [
            ("E2E SS AES256", "in-ss-aes"),
            ("E2E SS ChaCha20", "in-ss-chacha"),
            ("E2E VMess TCP", "in-vmess-tcp"),
            ("E2E VMess WS", "in-vmess-ws"),
            ("E2E VMess gRPC", "in-vmess-grpc"),
            ("E2E Trojan TCP", "in-trojan-tcp"),
            ("E2E Trojan WS", "in-trojan-ws"),
            ("E2E SOCKS5 Auth", "in-socks5"),
            ("E2E HTTP Auth", "in-http"),
            ("E2E HTTPS Auth", "in-https"),
            ("E2E Hysteria2 Obfs", "in-hy2"),
            ("E2E AnyTLS", "in-anytls"),
            ("E2E Hysteria1", "in-hy1"),
        ]
        for node_name, tag in core_nodes:
            res = probe_node(mihomo_api, mihomo_http, mihomo_socks, singbox_log, "Proxy", node_name, tag, "e2e-proxy.test", echo_port, args.timeout)
            log(f"  node {node_name:18s} ok={res['ok']} http={res['http_ok']} socks={res['socks_ok']} delay={res['delay_ms']} hits={res['sb_delta']}")
            if not res["ok"]:
                failures.append(f"Core node failed: {res}")

        clash_api_select(mihomo_api, "Proxy", "E2E SS AES256", args.timeout)
        routing_checks = [
            ("DOMAIN->Proxy", "e2e-proxy.test", echo_port, lambda c, b, d: c == 200 and ECHO_TOKEN in b and d >= 1),
            ("IP-CIDR->DIRECT", "127.0.0.1", echo_port, lambda c, b, d: c == 200 and ECHO_TOKEN in b and d == 0),
            ("DOMAIN->REJECT", "e2e-reject.test", echo_port, lambda c, _b, d: c != 200 and d == 0),
            ("DOMAIN->Auto", "e2e-auto.test", echo_port, lambda c, b, d: c == 200 and ECHO_TOKEN in b and d >= 1),
            ("DOMAIN->Fallback", "e2e-fb.test", echo_port, lambda c, b, d: c == 200 and ECHO_TOKEN in b and d >= 1),
            ("DOMAIN->LB", "e2e-lb.test", echo_port, lambda c, b, d: c == 200 and ECHO_TOKEN in b and d >= 1),
        ]
        for label, host, port, check_fn in routing_checks:
            before = count_total_inbound_hits(singbox_log)
            try:
                code, body = http_proxy_get(mihomo_http, host, port, "/echo", args.timeout)
            except Exception:
                code, body = 0, ""
            time.sleep(0.15)
            delta = count_total_inbound_hits(singbox_log) - before
            ok = check_fn(code, body, delta)
            log(f"  route {label:18s} ok={ok} http={code} sb_delta={delta}")
            if not ok:
                failures.append(f"Routing check failed: {label} (http={code}, sb_delta={delta})")
        env.stop_proc("mihomo")

        # rule-providers (expand=false)
        log("Phase 3b: Live rule-providers (expand=false)...")
        start_mihomo(env, mihomo_bin, mihomo_home, outputs["core_expand_false"], mihomo_api, "mihomo-ruleprov")
        prov_names: List[str] = []
        rp_deadline = time.monotonic() + 5.0
        while time.monotonic() < rp_deadline:
            prov_json = clash_api_get_json(mihomo_api, "/providers/rules", args.timeout)
            prov_names = list((prov_json.get("providers") or {}).keys())
            if prov_names:
                break
            time.sleep(0.2)
        before = count_total_inbound_hits(singbox_log)
        rp_code, rp_body = http_proxy_get(mihomo_http, "e2e-provider.test", echo_port, "/echo", args.timeout)
        time.sleep(0.15)
        rp_delta = count_total_inbound_hits(singbox_log) - before
        rp_ok = bool(prov_names) and rp_code == 200 and ECHO_TOKEN in rp_body and rp_delta >= 1
        log(f"  rule-providers ok={rp_ok} names={prov_names} http={rp_code} sb_delta={rp_delta}")
        if not rp_ok:
            failures.append(f"rule-providers check failed: names={prov_names} http={rp_code} sb_delta={rp_delta}")
        env.stop_proc("mihomo")

        # proxy-providers (list=true)
        log("Phase 3c: Live proxy-providers (list=true)...")
        prov_file = mihomo_home / "e2e_rs_provider.yaml"
        shutil.copy2(outputs["core_nodelist"], prov_file)
        pp_cfg = env.tmp_dir / "proxy_provider.yaml"
        pp_cfg.write_text(
            f"port: {mihomo_http}\n"
            f"socks-port: {mihomo_socks}\n"
            "allow-lan: false\n"
            "mode: rule\n"
            "log-level: info\n"
            f"external-controller: 127.0.0.1:{mihomo_api}\n"
            "proxy-providers:\n"
            "  e2e_rs:\n"
            "    type: file\n"
            f"    path: {prov_file}\n"
            "proxy-groups:\n"
            "  - name: Proxy\n"
            "    type: select\n"
            "    use:\n"
            "      - e2e_rs\n"
            "rules:\n"
            "  - MATCH,Proxy\n",
            encoding="utf-8",
        )
        ok_pp, msg_pp = mihomo_test(mihomo_bin, mihomo_home, pp_cfg)
        if not ok_pp:
            failures.append(f"proxy-provider mihomo -t failed: {msg_pp}")
        start_mihomo(env, mihomo_bin, mihomo_home, pp_cfg, mihomo_api, "mihomo-proxyprov")
        before = count_total_inbound_hits(singbox_log)
        pp_code, pp_body = http_proxy_get(mihomo_http, "e2e-proxy.test", echo_port, "/echo", args.timeout)
        time.sleep(0.15)
        pp_delta = count_total_inbound_hits(singbox_log) - before
        pp_ok = pp_code == 200 and ECHO_TOKEN in pp_body and pp_delta >= 1
        log(f"  proxy-providers ok={pp_ok} http={pp_code} sb_delta={pp_delta}")
        if not pp_ok:
            failures.append(f"proxy-providers check failed: http={pp_code} sb_delta={pp_delta}")
        env.stop_proc("mihomo")

        # Live 7 VLESS nodes
        log("Phase 3d: Live VLESS 7 nodes...")
        start_mihomo(env, mihomo_bin, mihomo_home, outputs["vless_clash"], mihomo_api, "mihomo-vless")
        vless_nodes = [
            ("E2E VLESS TCP TLS", "in-vless-tcp-tls"),
            ("E2E VLESS Reality", "in-vless-reality"),
            ("E2E VLESS WS TLS", "in-vless-ws"),
            ("E2E VLESS HTTPUpgrade", "in-vless-httpupgrade"),
            ("E2E VLESS gRPC TLS", "in-vless-grpc"),
            ("E2E VLESS HTTP", "in-vless-http"),
            ("E2E VLESS H2 TLS", "in-vless-h2"),
        ]
        for node_name, tag in vless_nodes:
            res = probe_node(mihomo_api, mihomo_http, mihomo_socks, singbox_log, "AllProxy", node_name, tag, "e2e-vless.test", echo_port, args.timeout)
            log(f"  node {node_name:21s} ok={res['ok']} http={res['http_ok']} socks={res['socks_ok']} delay={res['delay_ms']} hits={res['sb_delta']}")
            if not res["ok"]:
                failures.append(f"VLESS node failed: {res}")
        env.stop_proc("mihomo")

        # Live 4 Snell v5/v6 nodes + multi-format round-trips
        snell_all_targets = [
            ("E2E Snell v6 Default", "in-snell-v6-def"),
            ("E2E Snell v6 Unshaped", "in-snell-v6-unshaped"),
            ("E2E Snell v6 Raw", "in-snell-v6-raw"),
            ("E2E Snell v5 HTTP", "in-snell-v5-http"),
        ]
        log("Phase 3e: Live multi-format round-trips (Core, VLESS, Snell v5/v6)...")
        round_trips = [
            ("core_b64", "e2e-proxy.test", [("E2E AnyTLS", "in-anytls"), ("E2E Hysteria2 Obfs", "in-hy2"), ("E2E SOCKS5 Auth", "in-socks5")]),
            ("core_surge", "e2e-proxy.test", [("E2E SOCKS5 Auth", "in-socks5")]),
            ("core_quanx", "e2e-proxy.test", [("E2E AnyTLS", "in-anytls")]),
            ("vless_b64", "e2e-vless.test", [("E2E VLESS Reality", "in-vless-reality"), ("E2E VLESS WS TLS", "in-vless-ws"), ("E2E VLESS HTTPUpgrade", "in-vless-httpupgrade"), ("E2E VLESS gRPC TLS", "in-vless-grpc")]),
            ("vless_surge6", "e2e-vless.test", [("E2E VLESS Reality", "in-vless-reality"), ("E2E VLESS WS TLS", "in-vless-ws"), ("E2E VLESS HTTPUpgrade", "in-vless-httpupgrade"), ("E2E VLESS gRPC TLS", "in-vless-grpc")]),
            (
                "vless_xray_json",
                "e2e-vless.test",
                [
                    (f"127.0.0.1:{proxy_ports['vless_tcp_tls']}", "in-vless-tcp-tls"),
                    (f"127.0.0.1:{proxy_ports['vless_reality']}", "in-vless-reality"),
                    (f"127.0.0.1:{proxy_ports['vless_ws']}", "in-vless-ws"),
                    (f"127.0.0.1:{proxy_ports['vless_httpupgrade']}", "in-vless-httpupgrade"),
                    (f"127.0.0.1:{proxy_ports['vless_grpc']}", "in-vless-grpc"),
                ],
            ),
            ("snell_clash", "e2e-snell.test", snell_all_targets),
            ("snell_surge_to_clash", "e2e-snell.test", snell_all_targets),
            (
                "snell_uri_to_clash",
                "e2e-snell.test",
                [
                    ("E2E Snell v6 Default", "in-snell-v6-def"),
                    ("E2E Snell v6 Unshaped", "in-snell-v6-unshaped"),
                    ("E2E Snell v5 HTTP", "in-snell-v5-http"),
                ],
            ),
            ("snell_uri_b64_to_clash", "e2e-snell.test", [("E2E Snell v6 Unshaped", "in-snell-v6-unshaped")]),
            ("netch_snell", "e2e-snell.test", [("E2E Snell v6 Netch", "in-snell-v6-unshaped")]),
        ]
        for case_name, host, targets in round_trips:
            start_mihomo(env, mihomo_bin, mihomo_home, outputs[case_name], mihomo_api, f"mihomo-{case_name}")
            for node_name, tag in targets:
                res = probe_node(mihomo_api, mihomo_http, mihomo_socks, singbox_log, "Proxy", node_name, tag, host, echo_port, args.timeout)
                log(f"  {case_name:22s} -> {node_name:21s} ok={res['ok']} hits={res['sb_delta']}")
                if not res["ok"]:
                    failures.append(f"Round-trip failed ({case_name}): {res}")
            env.stop_proc("mihomo")

        # Phase 3f: Live sing-box 1.14+ client verification for target=singbox Snell v6 & v5->v4 outbounds.
        log("Phase 3f: Live sing-box client Snell v6 & v5->v4 outbound verification...")
        sb_client_cfg = env.tmp_dir / "singbox-client-snell.json"
        sb_client_log = env.tmp_dir / "singbox-client-snell.log"
        sb_client_doc = {
            "log": {"level": "info", "output": str(sb_client_log), "timestamp": False},
            "inbounds": [
                {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": sb_client_mixed}
            ],
            "outbounds": snell_sb_outbounds + [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [
                    {"domain": ["e2e-sb-snell-def.test"], "action": "route", "outbound": "E2E Snell v6 Default"},
                    {"domain": ["e2e-sb-snell-unsh.test"], "action": "route", "outbound": "E2E Snell v6 Unshaped"},
                    {"domain": ["e2e-sb-snell-raw.test"], "action": "route", "outbound": "E2E Snell v6 Raw"},
                    {"domain": ["e2e-sb-snell-v4.test"], "action": "route", "outbound": "E2E Snell v5 HTTP"},
                ],
                "final": "direct",
            },
        }
        sb_client_cfg.write_text(json.dumps(sb_client_doc, indent=2), encoding="utf-8")
        ok_sb, msg_sb = singbox_check(singbox_bin, sb_client_cfg)
        if not ok_sb:
            failures.append(f"sing-box check failed for snell_singbox_out: {msg_sb}")
        else:
            env.spawn(
                "sing-box-client",
                [str(singbox_bin), "run", "-c", str(sb_client_cfg)],
                env.tmp_dir,
                env.tmp_dir / "singbox-client-stdout.log",
            )
            wait_for_tcp(sb_client_mixed, 10.0)
            sb_targets = [
                ("E2E Snell v6 Default", "e2e-sb-snell-def.test", "in-snell-v6-def"),
                ("E2E Snell v6 Unshaped", "e2e-sb-snell-unsh.test", "in-snell-v6-unshaped"),
                ("E2E Snell v6 Raw", "e2e-sb-snell-raw.test", "in-snell-v6-raw"),
                ("E2E Snell v5 HTTP", "e2e-sb-snell-v4.test", "in-snell-v5-http"),
            ]
            for label, host, tag in sb_targets:
                before = count_inbound_hits(singbox_log, tag)
                try:
                    hc, hb = http_proxy_get(sb_client_mixed, host, echo_port, "/echo", args.timeout)
                except Exception:
                    hc, hb = 0, ""
                try:
                    sc, sb_body = socks5_http_get(sb_client_mixed, host, echo_port, "/echo", args.timeout)
                except Exception:
                    sc, sb_body = 0, ""
                time.sleep(0.15)
                delta = count_inbound_hits(singbox_log, tag) - before
                ok = hc == 200 and ECHO_TOKEN in hb and sc == 200 and ECHO_TOKEN in sb_body and delta >= 2
                log(f"  sing-box -> {label:21s} ok={ok} http={hc == 200} socks={sc == 200} hits={delta}")
                if not ok:
                    failures.append(f"Sing-Box Snell client failed ({label}): http={hc} socks={sc} hits={delta}")
            env.stop_proc("sing-box-client")

            sb_log_txt = singbox_log.read_text(encoding="utf-8", errors="replace") if singbox_log.exists() else ""
            for expected_user_hit in (
                "[in-snell-v6-unshaped]: [e2e-u1] inbound connection to e2e-snell.test:",
                "[in-snell-v6-unshaped]: [e2e-u1] inbound connection to e2e-sb-snell-unsh.test:",
            ):
                if expected_user_hit not in sb_log_txt:
                    failures.append(f"Missing Snell v6 multi-user userkey auth hit in singbox.log: {expected_user_hit}")

        if parity_summary:
            log("Baseline parity summary (--compare-bin):")
            for line in parity_summary:
                log(f"  {line}")

        if failures:
            if singbox_log.exists():
                sb_lines = [
                    ln for ln in singbox_log.read_text(encoding="utf-8", errors="replace").splitlines()
                    if "ERROR" in ln or "reality" in ln.lower() or "snell" in ln.lower()
                ]
                if sb_lines:
                    log("sing-box error/reality/snell tail:")
                    for ln in sb_lines[-20:]:
                        log(f"  [sb] {ln}")
            if sb_client_log.exists():
                sbc_lines = [
                    ln for ln in sb_client_log.read_text(encoding="utf-8", errors="replace").splitlines()
                    if "ERROR" in ln or "WARN" in ln
                ]
                if sbc_lines:
                    log("sing-box-client error/warn tail:")
                    for ln in sbc_lines[-10:]:
                        log(f"  [sb-client] {ln}")
            for mlog in sorted(env.tmp_dir.glob("mihomo-*.log")):
                m_lines = [
                    ln for ln in mlog.read_text(encoding="utf-8", errors="replace").splitlines()
                    if "level=error" in ln or "warn" in ln.lower() or "err" in ln.lower()
                ]
                if m_lines:
                    log(f"{mlog.name} error/warn tail:")
                    for ln in m_lines[-10:]:
                        log(f"  [{mlog.stem}] {ln}")
            log(f"FAILED with {len(failures)} error(s):")
            for err in failures:
                log(f"  - {err}")
            return 1

        log("ALL E2E CHECKS PASSED (24/24 live nodes, 6 routing, rule/proxy providers, 11 multi-format round-trips, live sing-box Snell client)")
        return 0
    finally:
        cleanup = env.cleanup()
        log(f"Cleanup Verification: {json.dumps(cleanup)}")
        if cleanup.get("still_listening_tcp"):
            log(f"WARNING: TCP ports still listening after cleanup: {cleanup['still_listening_tcp']}")
        if not args.keep_artifacts and not cleanup.get("tmp_dir_removed"):
            log(f"WARNING: temp workspace was not removed: {cleanup.get('tmp_dir')}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full localhost E2E suite for subconverter-rs.")
    parser.add_argument("--repo-root", help="Repository root containing Cargo.toml and base/.")
    parser.add_argument("--bin", help="Path to existing subconverter binary (skips cargo build).")
    parser.add_argument("--release", action="store_true", help="Build release profile when --bin is omitted.")
    parser.add_argument("--mihomo-bin", help="Path to existing mihomo binary.")
    parser.add_argument("--singbox-bin", help="Path to existing sing-box binary.")
    parser.add_argument("--compare-bin", help="Optional baseline subconverter binary for parity diff.")
    parser.add_argument("--no-surge-validate", action="store_true", help="Skip remote Surge 6 profile validation.")
    parser.add_argument("--keep-artifacts", action="store_true", help="Keep /tmp/subconv-e2e-* after stopping processes.")
    parser.add_argument("--timeout", type=int, default=15, help="Per-request timeout in seconds (default: 15).")
    args = parser.parse_args()
    return run_suite(args)


if __name__ == "__main__":
    sys.exit(main())
