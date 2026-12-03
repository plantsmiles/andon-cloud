#!/usr/bin/env bash
# Fetch the latest official Cloudflare OpenAPI 3.0 specification into ./schemas/
# so maintainers can audit endpoint coverage and response schemas against upstream.
set -euo pipefail

DEST="${1:-schemas/cloudflare}"
mkdir -p "$DEST"

echo "Downloading official cloudflare/api-schemas openapi.yaml -> $DEST/openapi.yaml"
curl -fsSL "https://raw.githubusercontent.com/cloudflare/api-schemas/main/openapi.yaml" \
  -o "$DEST/openapi.yaml"

echo "Done ($(wc -l < "$DEST/openapi.yaml" | tr -d ' ') lines)."
