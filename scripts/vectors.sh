#!/usr/bin/env bash
# @file vectors.sh
# @brief Runs dybw-core's conformance vectors (src/vectors.rs).
# @description The vectors are those of the dybw-core commit pinned in
#   Cargo.lock: cargo checks out the whole repository at that commit.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
metadata="$(cargo metadata --locked --format-version 1)"
manifest="$(grep -o '"manifest_path":"[^"]*/crates/dybw-core/Cargo.toml"' <<< "${metadata}")" || {
  echo "dybw-core not found in the cargo metadata" >&2
  exit 1
}
manifest="${manifest#'"manifest_path":"'}"
export DYBW_VECTORS_DIR="${manifest%/crates/*}/vectors"
echo "vectors: ${DYBW_VECTORS_DIR}"
cargo test --locked --features vectors vectors::
