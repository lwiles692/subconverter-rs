#!/usr/bin/env bash
# Release build and packaging script for subconverter (Safe Rust).
# Produces:
#   <out_dir>/subconverter[.exe]  (executable)
#   <out_dir>/base/               (rules, templates, snippets, example configs)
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
mkdir -p "${OUT_DIR}"
install -m 755 "${BIN_SRC}" "${OUT_DIR}/${BIN_NAME}"
cp -r "${REPO_ROOT}/base" "${OUT_DIR}/base"

echo "[build_release] Packaged artifact ready at ${OUT_DIR}"
ls -lh "${OUT_DIR}/${BIN_NAME}"
