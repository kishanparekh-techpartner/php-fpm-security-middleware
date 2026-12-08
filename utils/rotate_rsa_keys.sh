#!/usr/bin/env bash
set -euo pipefail
umask 027

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEY_DIR="${ROOT_DIR}/keys"
RSA_BITS=2048

PRIV_FILE="${KEY_DIR}/rsa_priv.pem"
PREV_PRIV_FILE="${KEY_DIR}/rsa_priv.prev.pem"
PUB_FILE="${KEY_DIR}/rsa_pub.pem"

mkdir -p "${KEY_DIR}"
TMP_PRIV=$(mktemp "${KEY_DIR}/.priv.XXXXXX")
TMP_PUB=$(mktemp "${KEY_DIR}/.pub.XXXXXX")
trap 'rm -f "${TMP_PRIV}" "${TMP_PUB}"' EXIT

openssl genpkey -algorithm RSA -out "${TMP_PRIV}" -pkeyopt rsa_keygen_bits:${RSA_BITS} 2>/dev/null
openssl rsa -pubout -in "${TMP_PRIV}" -out "${TMP_PUB}" 2>/dev/null
openssl rsa -in "${TMP_PRIV}" -check -noout >/dev/null 2>&1
openssl rsa -pubin -in "${TMP_PUB}" -noout >/dev/null 2>&1

[[ -f "${PRIV_FILE}" ]] && cp -f "${PRIV_FILE}" "${PREV_PRIV_FILE}" && chmod 640 "${PREV_PRIV_FILE}"
chmod 640 "${TMP_PRIV}" "${TMP_PUB}"
mv -f "${TMP_PRIV}" "${PRIV_FILE}"
mv -f "${TMP_PUB}" "${PUB_FILE}"
trap - EXIT

echo "OK: RSA-${RSA_BITS} keys rotated atomically in ${KEY_DIR}"
