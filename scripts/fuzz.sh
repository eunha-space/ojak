#!/bin/sh
# Fuzz what ojak reads from strangers: scripts/fuzz.sh TARGET [libFuzzer options]
#
# The targets are laid out for cargo-fuzz, which needs a nightly toolchain and
# is what to use for AddressSanitizer. Everything here is safe Rust, so
# coverage is all that is asked for, and stable has that.
set -eu
target=${1:?usage: scripts/fuzz.sh TARGET [libFuzzer options]}
shift
cd "$(dirname "$0")/../fuzz"
host=$(rustc -vV | sed -n 's/^host: //p')
RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares -Ccodegen-units=1" \
  cargo build --release --target "$host" --bin "$target"
mkdir -p "corpus/$target" "artifacts/$target"
seeds=
case $target in
  json_ld) seeds=../crates/ojak-jsonld/tests/canonical ;;
  *) if [ -d "seeds/$target" ]; then seeds=seeds/$target; fi ;;
esac
exec "${CARGO_TARGET_DIR:-target}/$host/release/$target" \
  -artifact_prefix="artifacts/$target/" -timeout=10 -rss_limit_mb=2048 "$@" "corpus/$target" $seeds
