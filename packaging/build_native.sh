#!/usr/bin/env bash
# Build a stand-alone Rust distribution. This never touches the legacy download directory.
set -euo pipefail
cd "$(dirname "$0")/.."
usage() {
  echo 'Usage: packaging/build_native.sh [--target TRIPLE | --universal-macos] [--no-build]' >&2
  exit 2
}
# GUI shells on macOS sometimes omit both rustup shims and the stable toolchain.
# Keep the fallback local to this process and respect an explicitly selected PATH.
if ! command -v rustc >/dev/null || ! command -v cargo >/dev/null; then
  candidates=("$HOME/.cargo/bin")
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) candidates+=("$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin") ;;
    Darwin-x86_64) candidates+=("$HOME/.rustup/toolchains/stable-x86_64-apple-darwin/bin") ;;
  esac
  for tools in "${candidates[@]}"; do
    if [[ -x $tools/cargo && -x $tools/rustc ]]; then
      export PATH="$tools:$PATH"
      break
    fi
  done
fi
host=$(rustc -vV | awk '/^host: /{print $2}')
target=$host
compile=1
explicit=0
while (( $# )); do
  case "$1" in
    --no-build) compile=0 ;;
    --target) (( $# > 1 && !explicit )) || usage
      explicit=1
      shift
      target=$1 ;;
    --universal-macos) (( !explicit )) || usage
      explicit=1
      target=universal-apple-darwin ;;
    *) usage ;;
  esac
  shift
done
ext=
case "$target" in
  aarch64-apple-darwin) platform=macos-arm64 ;;
  x86_64-apple-darwin) platform=macos-x64 ;;
  universal-apple-darwin) platform=macos-universal ;;
  aarch64-unknown-linux-gnu) platform=linux-arm64 ;;
  x86_64-unknown-linux-gnu) platform=linux-x64 ;;
  x86_64-pc-windows-gnu|x86_64-pc-windows-msvc) platform=windows-x64; ext=.exe ;;
  *) echo "Unsupported target $target. Use cargo build --release --locked for other targets." >&2; exit 2 ;;
esac

out=${CARGO_TARGET_DIR:-target}
mkdir -p "$out/packages"
out=$(cd "$out" && pwd)
name=team-workers-rust-$platform
stage=$(mktemp -d "$out/packages/.native.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
pkg=$stage/$name
mkdir -p "$pkg"
programs=(team-workers-hub team-workers-device team-workers-client)
build_release() {
  if (( compile )); then
    cargo build --release --locked --workspace "$@"
  fi
}
if [[ $platform == macos-universal ]]; then
  [[ $host == *-apple-darwin ]] || usage
  dirs=()
  for arch in aarch64 x86_64; do
    if [[ $host == "$arch-apple-darwin" ]]; then
      build_release
      dirs+=("$out/release")
    else
      build_release --target "$arch-apple-darwin"
      dirs+=("$out/$arch-apple-darwin/release")
    fi
  done
  for prog in "${programs[@]}"; do
    lipo -create "${dirs[0]}/$prog" "${dirs[1]}/$prog" -output "$pkg/$prog"
    architectures=$(lipo -archs "$pkg/$prog")
    [[ " $architectures " == *" arm64 "* && " $architectures " == *" x86_64 "* ]] ||
      { echo "Incomplete universal binary $prog ($architectures)" >&2; exit 1; }
    codesign --verify --all-architectures "$pkg/$prog" 2>/dev/null ||
      codesign --force --sign - "$pkg/$prog"
    codesign --verify --all-architectures "$pkg/$prog"
  done
else
  dir=$out/release
  if (( explicit )); then
    build_release --target "$target"
    dir=$out/$target/release
  else
    build_release
  fi
  for prog in "${programs[@]}"; do
    cp "$dir/$prog$ext" "$pkg/"
  done
fi
cp LICENSE docs/rust.md docs/lan.md "$pkg/"
if [[ -z $ext ]]; then
  cp packaging/smoke_native.sh "$pkg/"
fi
if [[ $platform == linux-* ]]; then
  cp deploy/team-workers-rust.service "$pkg/"
fi
checksum() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}
(cd "$pkg" && checksum * > SHA256SUMS)
if [[ $ext == .exe ]]; then
  archive=$name.zip
  (cd "$stage" && zip -q -X -r "$archive" "$name")
else
  archive=$name.tar.gz
  (cd "$stage" && COPYFILE_DISABLE=1 tar -czf "$archive" "$name")
fi
(cd "$stage" && checksum "$archive" > "$archive.sha256")
mv "$stage/$archive" "$stage/$archive.sha256" "$out/packages/"
echo "$out/packages/$archive"
