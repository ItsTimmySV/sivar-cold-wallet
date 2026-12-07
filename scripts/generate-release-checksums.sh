#!/usr/bin/env bash
set -euo pipefail

# Builds official Sivar Cold UI v2 binaries and generates SHA256SUMS.txt
# (and optional GPG detached signature if GPG_KEY_ID is set).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/release-bins}"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

echo "[1/3] Compiling LilyGO T-Display UI v2 (ESP32)..."
arduino-cli compile --fqbn esp32:esp32:esp32:PartitionScheme=huge_app \
  --output-dir "$OUT_DIR/lilygo-tdisplay-ui2" \
  "$ROOT_DIR/firmware/lilygo-tdisplay-ui2"

echo "[2/3] Compiling ESP32 Classic OLED UI v2 (ESP32)..."
arduino-cli compile --fqbn esp32:esp32:esp32:PartitionScheme=huge_app \
  --output-dir "$OUT_DIR/esp32-oled-ui2" \
  "$ROOT_DIR/firmware/esp32-oled-ui2"

echo "[3/3] Compiling ESP32-S3 OLED UI v2 (ESP32-S3)..."
arduino-cli compile --fqbn esp32:esp32:esp32s3:PartitionScheme=huge_app \
  --output-dir "$OUT_DIR/esp32s3-oled-ui2" \
  "$ROOT_DIR/firmware/esp32-oled-ui2"

cd "$OUT_DIR"
find . -type f -name '*.bin' | sort | xargs sha256sum > SHA256SUMS.txt
cat SHA256SUMS.txt

if [[ -n "${GPG_KEY_ID:-}" ]]; then
  echo "Signing SHA256SUMS.txt with GPG key $GPG_KEY_ID..."
  gpg --local-user "$GPG_KEY_ID" --armor --detach-sign SHA256SUMS.txt
fi

echo "Done. Release artifacts ready in: $OUT_DIR"
