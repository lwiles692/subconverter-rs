#!/usr/bin/env python3
"""Verify a packaged subconverter deployment archive (.tar.gz or .zip)."""

import argparse
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile

REQUIRED_FILES = [
    "pref.example.toml",
    "pref.example.ini",
    "pref.example.yml",
    "base/all_base.tpl",
    "snippets/groups.toml",
    "snippets/rulesets.toml",
    "snippets/emoji.toml",
    "config/ACL4SSR_Online.ini",
    "rules/ACL4SSR/Clash/ChinaDomain.list",
]

FORBIDDEN_ENTRIES = [
    "pref.toml",
    "pref.yml",
    "pref.ini",
    "cache",
]

MIN_RULE_FILES = 300


def extract_archive(archive_path: pathlib.Path, dest: pathlib.Path) -> None:
    name = archive_path.name.lower()
    if name.endswith(".tar.gz") or name.endswith(".tgz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            if sys.version_info >= (3, 12):
                tf.extractall(dest, filter="data")
            else:
                tf.extractall(dest)
    elif name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            zf.extractall(dest)
    else:
        raise ValueError(f"Unsupported archive format: {archive_path}")


def verify_layout(pkg_dir: pathlib.Path, archive_path: pathlib.Path, target: str) -> pathlib.Path:
    if not pkg_dir.is_dir():
        raise AssertionError(f"Missing top-level 'subconverter/' directory in {archive_path}")

    is_windows = "windows" in target
    bin_name = "subconverter.exe" if is_windows else "subconverter"
    bin_path = pkg_dir / bin_name
    if not bin_path.is_file():
        raise AssertionError(f"Missing binary: {bin_path}")

    if not is_windows and archive_path.name.lower().endswith((".tar.gz", ".tgz")):
        if not os.access(bin_path, os.X_OK):
            raise AssertionError(f"Executable bit not preserved on {bin_path}")

    for rel in REQUIRED_FILES:
        path = pkg_dir / rel
        if not path.is_file():
            raise AssertionError(f"Missing required file: {rel}")

    rules_dir = pkg_dir / "rules"
    rule_count = sum(1 for p in rules_dir.rglob("*") if p.is_file())
    if rule_count < MIN_RULE_FILES:
        raise AssertionError(f"Expected >= {MIN_RULE_FILES} rule files, found {rule_count}")

    for rel in FORBIDDEN_ENTRIES:
        path = pkg_dir / rel
        if path.exists():
            raise AssertionError(f"Unexpected runtime artifact in package: {rel}")

    print(f"[verify_package] Layout OK ({rule_count} rule files, binary={bin_name})")
    return bin_path


def verify_binary_portability(bin_path: pathlib.Path, target: str) -> None:
    file_cmd = shutil.which("file")
    if "linux-musl" in target and file_cmd:
        out = subprocess.check_output([file_cmd, str(bin_path)], text=True).strip()
        print(f"[verify_package] file: {out}")
        if "statically linked" not in out and "static-pie linked" not in out:
            raise AssertionError(f"Expected static Linux musl binary, got: {out}")
        if target.startswith("x86_64-"):
            ok = "x86-64" in out
        elif target.startswith("i686-"):
            ok = "Intel 80386" in out or "80386" in out or "i386" in out
        elif target.startswith("aarch64-"):
            ok = "aarch64" in out or "ARM aarch64" in out
        elif target.startswith("armv7-"):
            ok = "ARM" in out and "EABI5" in out
        else:
            ok = True
        if not ok:
            raise AssertionError(f"Binary architecture mismatch for {target}: {out}")

    if "apple-darwin" in target:
        if file_cmd:
            out = subprocess.check_output([file_cmd, str(bin_path)], text=True).strip()
            print(f"[verify_package] file: {out}")
            expected = (
                "Mach-O 64-bit executable x86_64"
                if target.startswith("x86_64-")
                else "Mach-O 64-bit executable arm64"
            )
            if expected not in out:
                raise AssertionError(f"Expected '{expected}', got: {out}")
        otool_cmd = shutil.which("otool")
        if otool_cmd:
            out = subprocess.check_output([otool_cmd, "-L", str(bin_path)], text=True)
            for line in out.splitlines()[1:]:
                stripped = line.strip()
                if not stripped:
                    continue
                lib = stripped.split(" ", 1)[0]
                if not (lib.startswith("/usr/lib/") or lib.startswith("/System/Library/")):
                    raise AssertionError(f"Unexpected non-system dylib dependency: {lib}")
            print("[verify_package] otool -L OK (system libraries only)")


def run_runtime_smoke(bin_path: pathlib.Path, pkg_dir: pathlib.Path, launch_cwd: pathlib.Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    env = os.environ.copy()
    env["PORT"] = str(port)
    proc = subprocess.Popen(
        [str(bin_path)],
        cwd=str(launch_cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        base_url = f"http://127.0.0.1:{port}"
        version_body = None
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                output = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"subconverter exited early ({proc.returncode}):\n{output}")
            try:
                with urllib.request.urlopen(f"{base_url}/version", timeout=2) as resp:
                    if resp.status == 200:
                        version_body = resp.read().decode("utf-8")
                        break
            except Exception:
                time.sleep(0.15)

        if version_body is None:
            output = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"Server did not become ready within 15s:\n{output}")
        if "subconverter v" not in version_body or "backend" not in version_body:
            raise AssertionError(f"Unexpected /version response: {version_body!r}")
        print(f"[verify_package] /version OK: {version_body.strip()!r}")

        auto_pref = pkg_dir / "pref.toml"
        if not auto_pref.is_file():
            raise AssertionError("Expected pref.toml to be auto-created from pref.example.toml")

        sub_url = (
            f"{base_url}/sub?target=clash&url="
            "vless%3A%2F%2F11111111-2222-3333-4444-555555555555%40127.0.0.1%3A443"
            "%3Fsecurity%3Dtls%26sni%3De2e.local%23DeploySmoke"
        )
        with urllib.request.urlopen(sub_url, timeout=15) as resp:
            if resp.status != 200:
                raise AssertionError(f"/sub returned HTTP {resp.status}")
            sub_body = resp.read().decode("utf-8")

        for needle in ("type: vless", "name: DeploySmoke", "proxy-groups:", "rules:"):
            if needle not in sub_body:
                raise AssertionError(f"Missing {needle!r} in full /sub Clash output")
        print(f"[verify_package] Runtime smoke OK (full Clash response: {len(sub_body)} bytes)")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify a subconverter deployment package.")
    parser.add_argument("archive", type=pathlib.Path)
    parser.add_argument("target", help="Rust target triple")
    parser.add_argument("--run-runtime", action="store_true", help="Launch binary and run HTTP smoke check")
    args = parser.parse_args()

    if not args.archive.is_file():
        raise FileNotFoundError(f"Archive not found: {args.archive}")

    with tempfile.TemporaryDirectory(prefix="subconv-verify-") as tmp:
        tmp_path = pathlib.Path(tmp)
        extract_archive(args.archive, tmp_path)
        pkg_dir = tmp_path / "subconverter"
        bin_path = verify_layout(pkg_dir, args.archive, args.target)
        verify_binary_portability(bin_path, args.target)
        if args.run_runtime:
            run_runtime_smoke(bin_path, pkg_dir, tmp_path)


if __name__ == "__main__":
    main()
