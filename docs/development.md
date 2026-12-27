# Building and testing Zalivka

## Project layout

| Area | Location |
| --- | --- |
| Command line, GPUI interface and shared actions | `src/cli.rs`, `src/gui.rs`, `src/gui/`, `src/operations.rs` |
| Mac identification and image cache | `src/mac_images.rs` |
| Firmware selection and verification | `src/catalog.rs`, `src/ipsw/`, `src/aea/`, `src/img4.rs` |
| DFU, signing and restoreOS | `src/dfu.rs`, `src/tss.rs`, `src/restore/` |
| USB multiplexing and network transfers | `src/mux/`, `src/asr.rs`, `src/fdr.rs`, `src/net/` |
| Unit tests and protocol tests | `tests/unit/`, `tests/protocols/` |
| Shared test helpers and reference inputs | `tests/support/`, `tests/fixtures/` |

Host integration lives in `src/platform/`. Native Windows, Linux and macOS
code has separate directories, `unix/` holds shared GSSAPI and usbmuxd support,
and `usb/` contains the hardware transports. The remaining files in that directory
select host behavior for drivers, proxy settings, certificate trust, language,
storage paths and desktop services. Public `drivers`, `usb` and `storage` APIs
keep callers independent of these implementations. Platform tests mirror this
layout under `tests/unit/platform/`.

USB discovery uses nusb hotplug notifications, with timed retries for interfaces
that are still starting and a periodic scan as a fallback. Native Recovery and
direct USB-mux writes queue up to eight transfers and reuse their buffers.
The Apple Windows driver keeps writes sequential to preserve packet ordering.

## Build from source

Run `rustup toolchain install` in the checkout to install Rust 1.100.1, rustfmt
and Clippy as specified in `rust-toolchain.toml`. Use the native compiler and
linker for your target. The `gui` feature builds the
[GPUI](https://github.com/zed-industries/gpui) desktop interface.

- **Windows** — Install the Visual C++ build tools for the target architecture
  and a Windows SDK containing `fxc.exe`. GPUI uses it to compile Direct3D 11
  shaders. Set `GPUI_FXC_PATH` to the full path of `fxc.exe` if detection fails.
  Cross-compiling a Windows GUI on another OS requires `GPUI_SHADERS_DIR`
  pointing to the `.cso` files from a matching Windows build of
  `gpui_renderer_d3d11`.
- **macOS** — Select the full Xcode installation and check the Metal compiler
  with `xcrun --sdk macosx metal --version`. If it is missing, install the
  [Metal Toolchain component](https://developer.apple.com/documentation/xcode/downloading-and-installing-additional-xcode-components)
  with `xcodebuild -downloadComponent metalToolchain`.
- **Ubuntu** — Install the network libraries and GPUI dependencies for X11,
  Wayland and font rendering.

```sh
sudo apt-get install pkg-config libxkbcommon-dev libxkbcommon-x11-dev libxcb1-dev \
  libwayland-dev libfontconfig1-dev libfreetype-dev libproxy-dev libkrb5-dev libclang-dev
```

Build a release executable with both interfaces or run the GUI from Cargo.

```sh
cargo build --release --locked --features gui
cargo run --locked --features gui -- gui
```

Cargo writes release binaries to `target/release/`. Omit the GUI feature for a CLI build.

```sh
cargo build --release --locked
```

The PowerShell build script creates a versioned executable in `artifacts/`, copies
language packs, and writes JSON build metadata with its SHA-256. Add `-Check`
to run the checks first.

```powershell
.\scripts\build.ps1
.\scripts\build.ps1 -Check
```

| Option | Behavior |
| --- | --- |
| `-Check` | Run formatting, Clippy, and native tests with all features. This requires GPUI dependencies even with `-CliOnly`. |
| `-OutputDirectory PATH` | Write versioned builds to a separate directory. |
| `-DebugBuild` | Build with the debug profile. |
| `-CliOnly` | Build without the GUI. |
| `-Target aarch64-pc-windows-msvc` | Build for an explicitly installed Rust target. |

The script requires `cargo` on `PATH` and compiler tools for the chosen target.
`-Check` tests the host platform. `-Target` selects the build target. Intermediate
files go to `target/build/`. Run the copy in `artifacts/` so a running Windows
executable does not lock the next build's output.

### Build metadata

Local build versions include the Git revision and build timestamp. The adjacent
JSON records the version, SHA-256, timestamp, compiler, target, profile, and
enabled features. An existing executable with the same version is reused only
if its SHA-256 matches. A hash mismatch stops the build and preserves the file.

## Package a local build

From the checkout root in PowerShell, select the exact version returned by the
build script. This example packages a native Windows x64 build.

```powershell
$exe = ./scripts/build.ps1 -Check
$info = Get-Content -LiteralPath "$exe.json" -Raw | ConvertFrom-Json
./scripts/package.ps1 -Version $info.version -Platform windows-x86_64
```

`package.ps1` verifies the executable name, version and SHA-256 before creating
the archive and its checksum in `dist/`. Use `-InputDirectory` for a custom
build directory and `-OutputDirectory` to change the package destination.
Keep the executable, matching JSON and `locales/` together.

Cargo uses `target/` for generated files. Local build copies go to `artifacts/`
and project experiments belong in `.cache/`. These directories and `dist/` are
ignored by Git. `scripts/cleanup.ps1` manages Windows Apple USB **drivers**.
Its `-Apply` option removes devices and driver packages. Use `cargo clean`
for Cargo build files.

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --no-default-features
```

The Linux desktop proxy tests require `gsettings-desktop-schemas` and
`libglib2.0-bin`. They use temporary GNOME/KDE configurations and leave the
user's settings untouched. Two optional integration tests also use disposable
configuration and credentials. Run each test by name.

```sh
# Needs krb5-kdc, krb5-admin-server, krb5-user and Python 3.
cargo test --all-features --lib kerberos_authenticates_http_and_fdr_tunnels -- --ignored
# Needs libnss-wrapper and free local TCP port 80.
ZALIVKA_NSS_WRAPPER=/usr/lib/x86_64-linux-gnu/libnss_wrapper.so \
  cargo test --all-features --lib wpad_discovers -- --ignored
```

The Kerberos fixture starts a temporary KDC on a loopback high port and checks
HTTP and FDR authentication with actual tickets. The WPAD fixture maps `wpad`
to loopback only in its child process. Neither changes system DNS, network
settings, Kerberos configuration, or the user's credential cache.

To check a universal Mac IPSW offline, the optional test below selects each
primary Erase and Update identity, verifies its boot components, checks its
recoveryOS companion and builds signing requests with synthetic device fields.
For identities with an Ace3 controller it checks product revision `0x20`.
It does not contact Apple or open USB. Use `verify` to scan the full archive.

```sh
ZALIVKA_MAC_IPSW=/path/to/Mac.ipsw \
  cargo test --release --locked --all-features --lib offline_mac_restore_matrix -- --ignored --nocapture
```

## GitHub Actions and releases

The [Check workflow](https://github.com/mryolkis/zalivka/blob/main/.github/workflows/check.yml) runs formatting, Clippy, and
tests on Windows and Linux (x86_64 and ARM64) and on macOS (Apple Silicon and
Intel) for pushes and pull requests. Linux checks also exercise a disposable
local Kerberos realm. macOS checks compile against the Apple SDK and exercise
native CFNetwork PAC resolution. Check jobs cache Cargo downloads and compiled
dependencies between runs with
[rust-cache](https://github.com/Swatinem/rust-cache). Release builds run
uncached so they do not compete for the repository cache budget.

After successful checks, branch pushes, pull requests and manual Check runs
also build release-profile executables with the GUI and CLI for all six targets.
Download `zalivka-dirty-TARGET` from the run's **Artifacts** section within 14 days.
Each package includes the executable, JSON build metadata, language packs,
documentation and licenses. The SHA-256 file accompanies the archive. Linux
packages also include the USB access rule.
Windows uses ZIP archives. Linux and macOS use tar.gz. macOS test builds are
separate ARM64 and Intel binaries.

These CI builds set `ZALIVKA_DIRTY_BUILD=1`, so versions include the commit,
`.dirty` and build timestamp even from a clean checkout, for example
`0.2.3+deadbeef.dirty.TIMESTAMP`. Tag pushes keep release packaging in the
separate workflow below.

The [Build and release workflow](https://github.com/mryolkis/zalivka/blob/main/.github/workflows/release.yml) builds Windows
and Linux packages for x86_64 and ARM64, plus a universal macOS binary, after
the same checks. Pushing a version tag on a commit containing the workflow
publishes a GitHub Release. Choose a new version for each release.

```sh
git tag v0.2.0
git push origin v0.2.0
```

The tag `v0.2.0` selects version `0.2.0` in the program, package
metadata, and filenames. SemVer tags with or without `v` are accepted, including
prerelease and build metadata. The workflow updates `Cargo.toml` and `Cargo.lock`
only in the runner's checkout. A separate version bump commit is optional.

Publication waits for all platform builds. Releases include Windows ZIPs,
Linux tar.gz archives, the universal macOS tar.gz, checksums and release notes.

Prerelease tags such as `v0.2.0-rc.1` are marked as prereleases and do not become
latest. Publication uses the built-in `GITHUB_TOKEN` without additional secrets.
The workflow preserves existing releases.

For a build without publication, select a branch under **Actions → Build and
release → Run workflow**. All targets in that attempt share a version such as
`0.3.3+deadbeef.dirty.320996825.1`. The two macOS architectures use that same
version so the workflow can combine them into a universal executable.
Download the resulting archives from **Artifacts**.

[Back to Zalivka](../README.md)
