#!/usr/bin/env bash
# Sign release archives for the boundtree auto-updater.
#
# usage: scripts/sign-update.sh <version> <archive>...
#
# Writes <archive>.sig (raw 64-byte Ed25519 signature) next to each archive.
# The app only installs an archive whose signature matches the public key in
# lan-mouse-gtk/src/update.rs. The signed message binds version and asset
# name, so an old or foreign archive cannot be replayed as a newer update.
#
# Key: $BOUNDTREE_UPDATE_KEY, default ~/.config/boundtree-release/update-signing-key.pem.
# Never commit it. Losing it means installed copies can no longer auto-update.
set -euo pipefail

version=${1:?usage: sign-update.sh <version> <archive>...}
version=${version#v}
shift
key=${BOUNDTREE_UPDATE_KEY:-$HOME/.config/boundtree-release/update-signing-key.pem}
openssl=${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}
command -v "$openssl" >/dev/null || openssl=openssl
if ! "$openssl" version | grep -q '^OpenSSL 3'; then
    echo "sign-update.sh: needs OpenSSL 3 (LibreSSL cannot sign raw Ed25519); set OPENSSL=" >&2
    exit 1
fi

for archive in "$@"; do
    sha=$(shasum -a 256 "$archive" | cut -d' ' -f1)
    msg=$(mktemp)
    printf 'boundtree-update\nversion=%s\nasset=%s\nsha256=%s\n' \
        "$version" "$(basename "$archive")" "$sha" >"$msg"
    "$openssl" pkeyutl -sign -inkey "$key" -rawin -in "$msg" -out "$archive.sig"
    rm -f "$msg"
    echo "signed $archive -> $archive.sig"
done
