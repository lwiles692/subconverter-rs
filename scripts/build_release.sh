#!/usr/bin/env bash
# Release build and packaging script for subconverter (Safe Rust).
# Produces a ready-to-deploy directory at <out_dir>:
#   <out_dir>/subconverter[.exe]  (executable)
#   <out_dir>/pref.example.*      (example configs, auto-copied on first start)
#   <out_dir>/base/               (templates)
#   <out_dir>/config/             (external configs)
#   <out_dir>/profiles/           (generator profiles)
#   <out_dir>/rules/              (local rulesets)
#   <out_dir>/snippets/           (rule/group/emoji snippets)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/dist/subconverter}"
PROFILE_ARGS="${PROFILE_ARGS:---release --locked}"
TARGET="${TARGET:-}"

BUILD_CMD=(cargo build)
read -r -a PROFILE_ARR <<< "${PROFILE_ARGS}"
BUILD_CMD+=("${PROFILE_ARR[@]}")
if [[ -n "${TARGET}" ]]; then
  BUILD_CMD+=(--target "${TARGET}")
  TARGET_DIR="${REPO_ROOT}/target/${TARGET}/release"
else
  TARGET_DIR="${REPO_ROOT}/target/release"
fi

echo "[build_release] Running: ${BUILD_CMD[*]}"
(cd "${REPO_ROOT}" && "${BUILD_CMD[@]}")

if [[ -f "${TARGET_DIR}/subconverter.exe" ]]; then
  BIN_NAME="subconverter.exe"
else
  BIN_NAME="subconverter"
fi
BIN_SRC="${TARGET_DIR}/${BIN_NAME}"

if [[ ! -f "${BIN_SRC}" ]]; then
  echo "[build_release] ERROR: binary not found at ${BIN_SRC}" >&2
  exit 1
fi

rm -rf "${OUT_DIR}"
mkdir -p "$(dirname "${OUT_DIR}")"
cp -R "${REPO_ROOT}/base" "${OUT_DIR}"
rm -rf "${OUT_DIR}/cache" "${OUT_DIR}/pref.ini" "${OUT_DIR}/pref.yml" "${OUT_DIR}/pref.toml"
install -m 755 "${BIN_SRC}" "${OUT_DIR}/${BIN_NAME}"

echo "[build_release] Packaged artifact ready at ${OUT_DIR}"
ls -lh "${OUT_DIR}/${BIN_NAME}"
