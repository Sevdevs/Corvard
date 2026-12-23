#!/usr/bin/env bash
# Download the Linux x64 scanner binaries Elucetic drives, pinned to known-good
# versions and checksum-verified where upstream publishes checksums. This is
# the Linux equivalent of install_tools.ps1 and is run inside the Docker build;
# it is not needed when running from the container image (the binaries are
# already baked in). Usage: fetch_tools.sh <output-dir>
set -euo pipefail

OUT="${1:-/out}"
mkdir -p "$OUT"
TMP="$(mktemp -d)"
cd "$TMP"

# name | repo | version | archive extension (zip or tar.gz)
fetch() {
  local name="$1" repo="$2" ver="$3" ext="${4:-zip}"
  local asset="${name}_${ver}_linux_amd64.${ext}"
  local base="https://github.com/${repo}/releases/download/v${ver}"
  echo "== ${name} ${ver}"
  curl -fsSL -o "$asset" "${base}/${asset}"
  # Verify against the release's published checksums when available.
  if curl -fsSL -o checksums.txt "${base}/${name}_${ver}_checksums.txt" 2>/dev/null; then
    grep " ${asset}\$" checksums.txt | sha256sum -c -
  else
    echo "   (no checksums file published; continuing)"
  fi
  case "$ext" in
    zip)    unzip -o -j "$asset" "$name" -d "$OUT" ;;
    tar.gz) tar -xzf "$asset" -C "$OUT" "$name" ;;
  esac
  chmod +x "$OUT/$name"
}

fetch subfinder projectdiscovery/subfinder 2.17.0 zip
fetch httpx     projectdiscovery/httpx     1.12.0 zip
fetch dnsx      projectdiscovery/dnsx      1.3.1  zip
fetch katana    projectdiscovery/katana    1.8.0  zip
fetch nuclei    projectdiscovery/nuclei    3.11.1 zip
fetch ffuf      ffuf/ffuf                  2.3.0  tar.gz

# gowitness ships a bare binary with no checksums file, and its tags carry no
# leading "v".
echo "== gowitness 3.2.2"
curl -fsSL -o "$OUT/gowitness" \
  "https://github.com/sensepost/gowitness/releases/download/3.2.2/gowitness-3.2.2-linux-amd64"
chmod +x "$OUT/gowitness"

echo "Installed tools:"
ls -la "$OUT"
rm -rf "$TMP"
