#!/usr/bin/env bash
# Rebuild a release tarball yourself and print its SHA-256, to compare with the
# SHA256SUMS in the draft GitHub release before signing it.
#
#   tools/reproduce-release.sh <git ref, e.g. v0.0.2> [arm64|amd64]
#
# Builds in a clean Ubuntu 24.04 container (the same release as the CI runner)
# from `git archive <ref>` of this checkout, with the same Rust version
# (rust-toolchain.toml), the same build-path mappings and the same tar and gzip
# settings as .github/workflows/release.yml. Needs Docker and network access
# (Ubuntu packages, rustup, crates). Nothing is installed on your machine.
# BUILD_DIR changes the folder used inside the container (default /guard-dog);
# the result must not depend on it.
set -euo pipefail

ref=${1:?usage: tools/reproduce-release.sh <git ref> [arm64|amd64]}
arch=${2:-arm64}
case $arch in arm64|amd64) ;; *) echo "arch must be arm64 or amd64" >&2; exit 2 ;; esac
[[ $ref =~ ^[0-9A-Za-z._/-]{1,100}$ ]] || { echo "unexpected ref" >&2; exit 2; }
build_dir=${BUILD_DIR:-/guard-dog}
[[ $build_dir =~ ^/[a-z0-9/_-]{1,60}$ ]] || { echo "BUILD_DIR must be a plain absolute path" >&2; exit 2; }

root=$(git rev-parse --show-toplevel)
commit=$(git -C "$root" rev-parse --verify "${ref}^{commit}")
mtime=$(git -C "$root" log -1 --format=%ct "$commit")
toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' <(git -C "$root" show "${commit}:rust-toolchain.toml"))
[[ $toolchain =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "could not read the pinned toolchain" >&2; exit 1; }
tag_name=${ref##*/}
name="guard-dog-${tag_name}-linux-${arch}"

out=$(mktemp -d)
git -C "$root" archive --format=tar "$commit" > "$out/src.tar"

docker run --rm --platform "linux/${arch}" \
  -e COMMIT="$commit" -e MTIME="$mtime" -e TOOLCHAIN="$toolchain" -e NAME="$name" -e BUILD_DIR="$build_dir" \
  -v "$out:/out" \
  ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b \
  bash -euo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl gcc libc6-dev >/dev/null
    export CARGO_HOME=/root/.cargo RUSTUP_HOME=/root/.rustup PATH=/root/.cargo/bin:$PATH
    curl -sSf --proto =https --tlsv1.2 https://sh.rustup.rs | sh -s -- -y -q --profile minimal --default-toolchain "$TOOLCHAIN" >/dev/null
    mkdir -p "$BUILD_DIR" && tar -xf /out/src.tar -C "$BUILD_DIR" && cd "$BUILD_DIR"
    export CARGO_INCREMENTAL=0 GD_GIT_COMMIT="$COMMIT"
    export RUSTFLAGS="-D warnings --remap-path-prefix=$BUILD_DIR=/guard-dog --remap-path-prefix=$CARGO_HOME=/cargo"
    cargo build --locked --release -p guard-dog -q
    mkdir -p "dist/$NAME"
    cp target/release/guard-dog LICENSE NOTICE README.md "dist/$NAME/"
    tar --sort=name --owner=0 --group=0 --numeric-owner --mode="u=rwX,go=rX" \
      --mtime="@$MTIME" -C dist -cf - "$NAME" | gzip -n -9 > "/out/$NAME.tar.gz"
    sha256sum target/release/guard-dog | sed "s|target/release/guard-dog|binary|"
  '
(cd "$out" && sha256sum "$name.tar.gz")
echo "tarball kept in $out"
