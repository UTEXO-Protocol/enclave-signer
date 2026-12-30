# Reproduce a release

Anyone can rebuild the EIFs of a published release and check that PCR0, PCR1
and PCR2 equal the published values. `build/reproduce-release.py` does the
rebuild and the comparison. Every source of the enclave workspace is public,
so a rebuild needs no credential.

```sh
python3 build/reproduce-release.py <release-tag> [<work-dir>]
```

## What a match proves

A match proves that the published PCR0, PCR1 and PCR2 of each role come from
the release commit, built with its profile, the measured inputs in its
`IMAGE-ENV.json` and the Nitro kernel and init files of the pinned `nitro-cli`
commit, on your host.

A match does not prove:

- that a running signer uses this image. Check its attestation against these
  PCRs; see [verify a signer](verify-a-signer.md).
- that the measured inputs are the approved ones. The script copies the asset
  id, the contracts, the KMS account list and the gas selectors from the
  release's `IMAGE-ENV.json`. Read that file and approve each value
  independently.
- that the source is correct. The rebuild shows which source produced the
  image, not what the source does.

One match is one builder. Approve the PCRs of a release after matching
results from independent builders on different hosts
([reproducibility](building.md#reproducibility)).

## Requirements

- **Linux x86_64.** `nitro-cli` runs only on Linux. On another host, such as a
  Mac, the script does the build in a container; see
  [Mac and other hosts](#mac-and-other-hosts).
- **Docker** with the Buildx plugin, usable by your user. The release's
  `toolchain.json` names the Docker and Buildx versions of the release builder.
  Another version can give the same PCRs; record yours with the result. The
  script runs BuildKit from the image that `toolchain.json` pins by digest.
- **git, jq, sha256sum** and **Python 3** with `tarfile` extraction filters
  (Python 3.12 or later, or a security release of an earlier version that has
  them).
- **Tools to build `nitro-cli`**: cargo and rustc, clang, libclang, cmake, make,
  pkg-config, the OpenSSL headers and perl. Set `LIBCLANG_PATH` when bindgen
  does not find libclang. Rust must meet the minimum version of the pinned
  `nitro-cli` (1.92 or later for `nitro-cli` 1.4.5); the build of `nitro-cli`
  fails otherwise. The host compiler builds only `nitro-cli`. The recipes
  compile the enclave binary in Docker, with their pinned compiler image.
- **Network access** to `github.com`, Docker Hub, `snapshot.debian.org` and
  crates.io.
- **Time.** Each role compiles the enclave with link-time optimization. Run the
  script in `tmux` or under `nohup`, and do not stop the `cargo build` step in
  Docker when it prints nothing for a while.

The script needs no root access: `nitro-cli` writes its logs and artifacts in
the work directory.

### Mac and other hosts

On a host other than Linux x86_64, the script needs only Docker, able to run
`linux/amd64` containers, and Python 3. It builds the image
`utexo-reproduce-host` from [`build/Dockerfile.reproduce`](../build/Dockerfile.reproduce),
with the Docker, Buildx and Rust versions of your checkout's
`build/toolchain.json`, and runs itself in a container of that image. The
command and the checks are the same.

- The container is privileged: it runs its own Docker daemon, which builds the
  enclave images for x86_64. This daemon runs its bundled `runc` under the name
  `oci-runtime` to avoid a `clone3 exec launcher` error on OrbStack 2.3.2.
  BuildKit still uses `buildkit-runc` for the recipe's `RUN` steps.
- On an Apple silicon Mac, the Docker VM must run `linux/amd64` containers with
  Rosetta. With Colima, start the VM with `--vm-type vz --vz-rosetta`. In Docker
  Desktop, turn on "Use Rosetta for x86_64/amd64 emulation on Apple Silicon".
  `dockerd` in the container does not start under QEMU.
- Rosetta creates the directory `$HOME/.cache/rosetta` in each container. The
  script puts a wrapper in front of `buildkit-runc` in its builder. The wrapper
  sets `HOME` to `/dev/shm` for each `RUN` step, so the directory does not enter
  the measured image. `emulator` in `reproduce-result.json` is then `Rosetta`.
- On an ARM host the whole build runs under emulation, so it is slower. The
  comparison is as strict: a PCR that matches is the hash of the same image.
  A mismatch under emulation does not show that the release is wrong; repeat
  the build on a Linux x86_64 host.
- `container_on` in `reproduce-result.json` names the real host. Report it with
  the result.

### Nix hosts

A `nix-shell` exports `SOURCE_DATE_EPOCH=315532800` (1980-01-01). The script
does not pass the caller's `SOURCE_DATE_EPOCH` to the build, and
`build/build-enclave.sh` refuses an inherited value that is not the commit
time. The Rust of a nixpkgs channel can be older than `nitro-cli` requires.
One way to get the tools:

```sh
nix-shell -p git jq gcc gnumake cmake clang llvmPackages.libclang pkg-config openssl perl python3
export LIBCLANG_PATH="$(nix-build '<nixpkgs>' -A llvmPackages.libclang.lib --no-out-link)/lib"
# If its rustc is too old for nitro-cli, put a newer cargo and rustc first on PATH.
```

## Run

Run the script from a checkout of this repository that you have reviewed. The
script comes from your checkout. The source that it builds comes from a fresh
clone at the release commit, so local changes in your checkout cannot enter the
build.

```sh
python3 build/reproduce-release.py stage-mainnet-v0.1.3 "$HOME/reproduce-stage-mainnet-v0.1.3" \
  2>&1 | tee "$HOME/reproduce-stage-mainnet-v0.1.3.log"
```

The work directory defaults to `reproduce-<release-tag>` in the current
directory. A second run in the same directory reuses the `nitro-cli` and source
clones.

## What the script does

1. Checks the host: Linux x86_64 and the tools above. On another host, starts
   the container and does the next steps in it.
2. Downloads `SHA256SUMS`, `release-manifest.json`, `toolchain.json` and the
   archive of each role from the GitHub release of `UTEXO-Protocol/enclave-signer`.
   Checks each download against `SHA256SUMS`, `toolchain.json` against the
   manifest's `toolchain_sha256`, and each file in an archive against the
   manifest's hash for it. Refuses an archive path outside the role's
   directory, and a `metadata.json` that names another commit, profile or
   recipe.
3. Builds `nitro-cli` from the `nitro_commit` of `toolchain.json`, and checks
   that it reports the `nitro_version` of `toolchain.json`.
4. Creates a Buildx builder named `reproduce-<digest prefix>`, or
   `reproduce-rosetta-<digest prefix>` under Rosetta, with the
   `docker-container` driver on the `buildkit_image` of `toolchain.json`. The
   script selects it with `BUILDX_BUILDER` for its own builds; your default
   builder does not change.
5. Clones the repository into `<work-dir>/source` and checks out the release
   commit. Refuses a checkout with local changes or extra files, and a
   `build/toolchain.json` that differs from the release's `toolchain.json`.
6. Runs the release commit's `build/build-enclave.sh` for each role, with the
   profile and recipe of the role's `metadata.json` and the profile inputs from
   its `IMAGE-ENV.json`. The build gets a fresh environment: only the home
   directory, the locale, the temporary directory and the Docker connection
   variables pass from yours. Your `SOURCE_DATE_EPOCH`, `RUST_LOG` and measured
   overrides do not reach the build, so `build/build-enclave.sh` uses the commit
   time, as the release build did.
7. Compares each role with the release: the `nitro-cli` kernel and init file
   hashes against `builder-info.json`, `IMAGE-ENV.json` against the release's,
   and PCR0, PCR1 and PCR2 against `release-manifest.json`. Prints a `MATCH` or
   `MISMATCH` line for each check.

The script writes `<work-dir>/reproduce-result.json`, with the release, your
PCRs, the host and its Docker and Buildx versions. It exits with 0 when every
check matches and with 1 otherwise. A refused release or host stops it with
`Reproduction stopped:` and exit status 1.

`PROFILE_INPUTS` in the script maps the input variables of each profile in
`build/profiles/` to the `IMAGE-ENV.json` entries that they set. A test checks
that table against the profile scripts of the checkout. If a release's profile
reads other names, its `IMAGE-ENV.json` comparison fails. A wrong input gives a
mismatch, never a false match: the script compares the PCRs, not the inputs.

## If a check does not match

Do not change the recipes, the profile or the inputs to get a match: a build
from changed inputs proves nothing about the release.

- A blob hash differs, or PCR1 differs: the `nitro-cli` kernel and init files
  differ from the release builder's.
- `IMAGE-ENV.json` differs: the measured inputs differ, so the PCR comparison
  says nothing about the source.
- PCR0 and PCR2 differ while PCR1 and `IMAGE-ENV.json` match: the Docker image
  differs. Compare your Docker, Buildx and BuildKit versions with the release's
  `builder-info.json`.

Keep the log, `reproduce-result.json` and the output of `docker version` and
`docker buildx inspect <builder>` for the report.

## Record the result

Report each reproduction in a GitHub issue of this repository for the release
tag. Give the `MATCH` and `MISMATCH` lines, `reproduce-result.json` and every
change that you made to the host setup. A second builder on another host adds
their result to the same issue.

## Clean up

The script leaves the images `utexo-bridge-enclave-<role>:<release-tag>`, the
Buildx builder `reproduce-<digest prefix>` and the work directory. Remove the
builder with `docker buildx rm <builder>`.

On a Mac or another host that uses the container, the script leaves the image
`utexo-reproduce-host` and two volumes with the build and its Docker data:

```sh
docker volume rm reproduce-<release-tag>-docker reproduce-<release-tag>-work
docker image rm utexo-reproduce-host
```
