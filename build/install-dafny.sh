#!/usr/bin/env sh
# Installs the Dafny release that ships its own Z3 (the dotnet tool does not).
# Usage: build/install-dafny.sh <version> <dir>; then add <dir>/dafny to PATH.
set -eu
version="$1"; dir="$2"
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) os="arm64-macos-13" ;;
  Darwin-*) os="x64-macos-13" ;;
  *) os="x64-ubuntu-22.04" ;;
esac
mkdir -p "$dir"
curl -fsSL "https://github.com/dafny-lang/dafny/releases/download/v${version}/dafny-${version}-${os}.zip" -o "$dir/dafny.zip"
unzip -q -o "$dir/dafny.zip" -d "$dir"
rm "$dir/dafny.zip"
"$dir/dafny/dafny" --version
