#!/bin/sh
# Install the curlix binary from a GitHub release, checksum-verified.
#
#   curl -fsSL https://raw.githubusercontent.com/curlix-io/curlix/v0.3.0/scripts/install.sh | sh
#   CURLIX_VERSION=0.3.0 sh install.sh
#
# Env: CURLIX_VERSION (default: latest release), CURLIX_INSTALL_DIR
# (default: ~/.local/bin), CURLIX_RELEASE_BASE_URL (mirror/testing override).
# No sudo: if the install dir is not writable, this fails and says so.
set -eu

repo="curlix-io/curlix"
version="${CURLIX_VERSION:-${1:-}}"
install_dir="${CURLIX_INSTALL_DIR:-$HOME/.local/bin}"
base_url="${CURLIX_RELEASE_BASE_URL:-}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in linux|darwin) ;; *) echo "install: unsupported OS: $os" >&2; exit 1 ;; esac
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo "install: unsupported architecture: $arch" >&2; exit 1 ;;
esac

if [ -z "$base_url" ]; then
  if [ -n "$version" ]; then
    base_url="https://github.com/$repo/releases/download/v${version#v}"
  else
    base_url="https://github.com/$repo/releases/latest/download"
  fi
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

# checksums.txt names the exact archive for this platform; resolve the
# version from it so "latest" needs no API call.
curl -fsSL "$base_url/checksums.txt" -o "$tmp/checksums.txt" || {
  echo "install: no release assets at $base_url (is a release published?)" >&2; exit 1; }
archive="$(awk -v suf="_${os}_${arch}.tar.gz" '$2 ~ suf"$" {print $2}' "$tmp/checksums.txt" | head -n 1)"
[ -n "$archive" ] || { echo "install: no ${os}/${arch} archive in checksums.txt" >&2; exit 1; }

curl -fsSL "$base_url/$archive" -o "$tmp/$archive"
expected="$(awk -v a="$archive" '$2 == a {print $1}' "$tmp/checksums.txt")"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$archive" | awk '{print $1}')"
else
  actual="$(shasum -a 256 "$tmp/$archive" | awk '{print $1}')"
fi
[ "$actual" = "$expected" ] || { echo "install: checksum mismatch for $archive" >&2; exit 1; }

tar -xzf "$tmp/$archive" -C "$tmp" curlix
mkdir -p "$install_dir" 2>/dev/null || true
[ -w "$install_dir" ] || { echo "install: $install_dir not writable; set CURLIX_INSTALL_DIR" >&2; exit 1; }
install -m 0755 "$tmp/curlix" "$install_dir/curlix"
echo "installed: $install_dir/curlix ($archive, checksum verified)"
case ":$PATH:" in *":$install_dir:"*) ;; *) echo "note: add $install_dir to PATH" ;; esac
"$install_dir/curlix" --help >/dev/null 2>&1 || true
