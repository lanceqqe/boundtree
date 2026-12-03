#!/bin/bash
# Sign the macOS app bundle with a stable code-signing identity.
#
# macOS ties privacy permissions (Input Monitoring, Accessibility) to the
# bundle's designated requirement. With ad-hoc signing that requirement is the
# binary's hash, so every rebuild loses the permissions. Signing with a real
# identity (e.g. "Apple Development") keeps them across rebuilds.
#
# usage: BOUNDTREE_SIGN_IDENTITY="<identity name or SHA-1>" scripts/sign-macos.sh [APP]
#   list identities: security find-identity -v -p codesigning
#   without BOUNDTREE_SIGN_IDENTITY the bundle is signed ad-hoc ("-").
set -eu

app="${1:-target/release/bundle/osx/boundtree.app}"
identity="${BOUNDTREE_SIGN_IDENTITY:--}"

# No hardened runtime: the bundled Homebrew dylibs are not signed by the same
# team, and library validation would refuse to load them.
codesign --force --deep --sign "$identity" "$app"
codesign --verify --deep --strict "$app"
codesign -dr - "$app" 2>&1 | tail -1
