# Contributing to linux-anything

Contributions are welcome. This project is licensed under **GPL-3.0-only** ([LICENSE](LICENSE)), with generated adapters and scaffolds licensed under **0BSD** ([LICENSE-OUTPUT](LICENSE-OUTPUT)). By submitting a contribution, you agree that it is licensed under the same terms.

## Local Development

Requirements:
- Rust toolchain (Edition 2024)
- C/C++ compiler for building the embedded `tree-sitter` grammars (MSVC on Windows, GCC/Clang on Linux)

Check free disk space before building, and run Cargo sequentially with incremental compilation disabled to keep `target/` compact:

```powershell
$env:CARGO_INCREMENTAL = "0"
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

On Linux:

```sh
CARGO_INCREMENTAL=0 cargo clippy --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo test --locked
```

### Local Linux test images

Build the images needed by your test from the repository root. Build each local base image before its dependents.

```sh
docker build -t linux-anything-desktop:local tests/linux-desktop
docker build -t linux-anything-audio:local tests/linux-audio
docker build -t linux-anything-video:local tests/linux-video/image
docker build -t linux-anything-distribution:local tests/linux-distribution/image
docker build -t linux-anything-packagers:local tests/linux-distribution/tools
docker build -t linux-anything-release:local tests/linux-distribution/runtime
docker build -t linux-anything-discovery:local tests/linux-discovery/image
docker build -t linux-anything-traps:local tests/linux-traps/image
```

## Verification Standards

- Prefer real end-to-end tests with independent harness-owned observation over self-reported JSON flags or mocked pass states.
- Include negative (failing control) tests proving that broken candidates or tampered inputs fail `diff` and `gate` with non-zero exit codes.
- Keep `src/main.rs` top-level `--help` classification in sync when adding or renaming subcommands (`all_subcommands_are_classified_in_help` enforces this).
- Never commit generated build artifacts, recordings, local machine paths, or secrets.

## Pull Requests

1. Keep changes focused on a single concern.
2. Run `cargo clippy --all-targets --locked -- -D warnings` and the relevant test targets locally.
3. Update `README.md` and the relevant guides in `docs/` when behavior, CLI flags, or capability limits change.
