#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_FILE="${ROOT_DIR}/client-src/telemetry.source.js"
OUT_FILE="${ROOT_DIR}/public/ui_telemetry.js"

npx --yes javascript-obfuscator "${SRC_FILE}" \
  --output "${OUT_FILE}" \
  --compact true \
  --control-flow-flattening true \
  --control-flow-flattening-threshold 0.75 \
  --dead-code-injection true \
  --dead-code-injection-threshold 0.4 \
  --identifier-names-generator mangled-shuffled \
  --rename-globals false \
  --self-defending true \
  --string-array true \
  --string-array-encoding rc4 \
  --string-array-threshold 0.8 \
  --transform-object-keys true

echo "OK: Obfuscated ${SRC_FILE} -> ${OUT_FILE}"
