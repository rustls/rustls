#!/usr/bin/env bash

# Generates Model.lean from rustls/src/tls13/model.rs. Model.lean isn't checked
# in, so run this script before `lake build`.
#
# Needs `charon` and `aeneas` on PATH, at the revisions that match the
# `aeneas` requirement in lakefile.toml:
#
#   aeneas 6aaefc2be07fd1dc53a4074c383c29b33ff369fb
#   charon bea3fcc27f625ee05ffe2a1acd1d761e8d2f32b9
#
# The aeneas nix flake provides both:
#
#   nix build github:AeneasVerif/aeneas/6aaefc2be07fd1dc53a4074c383c29b33ff369fb
#   PATH=$PWD/result/bin:$PATH
#
# Afterwards, `lake build` checks that the result matches rfc9846.lean.

set -euo pipefail

cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

charon rustc --preset=aeneas --dest-file "$work/model.llbc" -- \
  --crate-type=lib --crate-name=model --edition=2024 \
  ../src/tls13/model.rs

aeneas -backend lean -use-lean-modules false -no-progress-bar \
  "$work/model.llbc" -dest .
