#!/usr/bin/env bash
# The image builds the enclave library without dev-dependencies. A crate that
# links the library that way must not reach the preset launch constructor or
# the launch slot. Run from the repository root. Needs jq.
set -euo pipefail
# Each case is a probe source and the only compiler errors it may give.
preset_src='use utexo_bridge_enclave::server::ServerContext;
fn names_the_constructor() { let _ = ServerContext::new; }
fn reads_the_launch(c: &ServerContext) { let _ = &c.launch; }
fn main() { names_the_constructor(); let _ = reads_the_launch; }'
preset_expected=$(printf '%s\t%s\t%s\n' \
  api-probe E0599 'no associated function or constant named `new` found for struct `ServerContext` in the current scope' \
  api-probe E0616 'field `launch` of struct `ServerContext` is private')
accessors_src='use utexo_bridge_enclave::server::ServerContext;
fn main() { let _ = ServerContext::launch_mut; let _ = ServerContext::into_launch; }'
accessors_expected=$(printf '%s\t%s\t%s\n' \
  api-probe E0599 'no associated function or constant named `launch_mut` found for struct `ServerContext` in the current scope' \
  api-probe E0599 'no associated function or constant named `into_launch` found for struct `ServerContext` in the current scope' | sort)
# The [patch.crates-io] section of the root manifest, up to the next section.
# Cargo applies only the [patch] of the workspace it builds, so the probe
# repeats it to resolve the crates the image builds.
patches=$(awk '/^\[/ { on = ($0 == "[patch.crates-io]") } on' Cargo.toml)
if [ -z "$patches" ]; then
  echo "::error::the root Cargo.toml has no [patch.crates-io] section"
  exit 1
fi
status=0
for role in mint-signer burn-signer; do
  # The image feature sets of the Dockerfiles.
  case $role in
    mint-signer) features='"vsock", "kms-recipient", "mint-signer"' ;;
    burn-signer) features='"vsock", "nsm-attestation", "burn-signer"' ;;
  esac
  for case in preset accessors; do
    probe=target/api-probe-$role-$case
    mkdir -p "$probe/src"
    cp Cargo.lock "$probe/"
    # The root release profile and patches, so the probe reuses the release
    # dependencies.
    cat > "$probe/Cargo.toml" <<EOF
[package]
name = "api-probe"
version = "0.0.0"
edition = "2021"
publish = false

[workspace]

[dependencies]
utexo-bridge-enclave = { path = "../../enclave", default-features = false, features = [$features] }

[profile.release]
opt-level = "z"
lto = true
strip = true
panic = "abort"
codegen-units = 1

$patches
EOF
    src=${case}_src expected=${case}_expected
    printf '%s\n' "${!src}" > "$probe/src/main.rs"
    if cargo check --release --message-format json --target-dir target \
        --manifest-path "$probe/Cargo.toml" >"$probe/check.json" 2>"$probe/check.log"; then
      echo "::error::the $role image library exposes the preset launch ($case)"
      status=1
      continue
    fi
    # Every compiler error from any package. Failure notes have another level.
    got=$(jq -r 'select(.reason == "compiler-message" and .message.level == "error")
      | [.target.name, (.message.code.code // "none"), .message.message] | @tsv' \
      "$probe/check.json" | sort)
    if [ "$got" != "${!expected}" ]; then
      echo "::error::the $role $case probe failed for another reason"
      jq -r 'select(.reason == "compiler-message") | .message.rendered' "$probe/check.json"
      cat "$probe/check.log"
      status=1
    fi
  done
done
exit "$status"
