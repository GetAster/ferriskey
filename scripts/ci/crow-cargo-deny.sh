#!/bin/sh
# The dependency check both Crow workflows run, from the checked-out tree.
# cargo-deny is pinned; the binary is kept in the shared /cache/cargo volume.
set -eu
if [ "$(cargo deny --version 2>/dev/null || true)" != "cargo-deny 0.19.0" ]; then
  cargo install --locked --version 0.19.0 cargo-deny
fi
git rev-parse HEAD
cargo deny fetch db
cargo deny --locked check
