#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
repo=itstone/fortivpntray
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' macos/Resources/Info.plist)
tag="v$version"
notes="$PWD/docs/releases/$tag.md"
archive=fortivpntray-macos-arm64.zip

if [[ ! -s "$notes" ]]; then
  echo "Missing release notes for $tag: $notes" >&2
  exit 1
fi
commit=$(git rev-parse HEAD)
if [[ -n "$(git status --porcelain)" || "$(git rev-parse "refs/tags/$tag^{commit}")" != "$commit" ]]; then
  echo "Check out $tag with a clean working tree before publishing." >&2
  exit 1
fi

macos/scripts/test.sh
cargo test --manifest-path macos/helper/Cargo.toml --locked
mkdir -p macos/dist
output=$(mktemp -d "$PWD/macos/dist/$tag.XXXXXX")
FORTIVPNTRAY_OUTPUT_DIR="$output" macos/scripts/build.sh
"$output/fortivpntray.app/Contents/MacOS/fortivpntray" --smoke-test
cd "$output"
unzip -tq "$archive"
shasum -a 256 "$archive" > SHA256SUMS

# Keep the release credential out of the build and test processes.
keychain=(-a itstone -s github.com/itstone/fortivpntray-release)
if security find-generic-password "${keychain[@]}" >/dev/null 2>&1; then
  GH_TOKEN=$(security find-generic-password "${keychain[@]}" -w)
  export GH_TOKEN
fi
if [[ "$(gh api "repos/$repo/commits/$tag" --jq .sha)" != "$commit" ]]; then
  echo "The GitHub tag $tag must point to $commit." >&2
  exit 1
fi
gh release create "$tag" --repo "$repo" --verify-tag --latest \
  --title "fortivpntray $tag" --notes-file "$notes" "$archive" SHA256SUMS
