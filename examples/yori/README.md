# Porting Yori HexDump to native Linux

This example compares one command from [Yori](https://github.com/malxau/yori) across Windows and Linux. It uses the original MSVC executable as the reference and a native C build on Linux. The recorded results below come from linux-anything 0.19.0 on x86-64.

[port.py](port.py) extracts the formatting and stream code from the pinned source and adapts Windows calls. The generated file contains 1,229 nonblank lines. [posix.c](posix.c) supplies 135 lines of native file, console and command-line handling. The Linux build preserves the original CRLF output.

## Catching a one-byte error

[The scenario](scenarios/hexdump.toml) runs six steps. Step three reads five bytes from offset 3 in a file containing `0123456789abcdefghij`. The expected text starts at `3`. [The test harness](verify.py) deliberately adds one to the requested offset in a second build. Both commands return success, so checking only the process exit status would miss the error.

![The recorded 34567 changes to 45678 in the broken build and returns to 34567 in the fixed build.](../../assets/yori.svg)

The gate compares the captured output, including spacing and line endings.

```text
$ linux-anything gate --run broken-run
failed broken-run | 1 cases
windows (windows x86_64) -> linux x86_64 | 0 matched, 1 failed
  hexdump step 3 | stdout: expected "00000000`00000003: 33 34 35 36 37                                   34567           \r\n", observed "00000000`00000004: 34 35 36 37 38                                   45678           \r\n"
[exit 1]
```

```text
$ linux-anything gate --run fixed
matched fixed | 1 cases
windows (windows x86_64) -> linux x86_64 | 1 matched, 0 failed
[exit 0]
```

Other steps cover grouping, hidden columns, binary conversion and the missing-file error. The gate result applies to those six steps. Interactive shell behavior and wildcard expansion remain outside this test.

## Reproduce the test

Use Windows x64 with PowerShell, Visual Studio 2022 C++ Build Tools, Docker configured for x86-64 Linux containers and both CLI binaries from the same version. The package test requires Landlock support in the Linux kernel. Run all commands from the repository root.

1. Save the [pinned MIT-licensed Yori source archive](https://github.com/malxau/yori/archive/3e00fa6ae6115d58c68edc1e4c19db83b3588cea.zip) as `target/yori-source.zip`. Create the directory first if necessary. [check.ps1](check.ps1) checks its SHA-256 before extracting it.
2. Build the Windows CLI with `cargo build --locked`. In a Linux checkout of the same revision, run `cargo build --locked --release --target x86_64-unknown-linux-gnu`. Copy the Linux executable to `target/x86_64-unknown-linux-gnu/release/linux-anything` in the Windows checkout.
3. Prepare the local test image if it is missing. The build downloads dependencies. The image tags identify the test environments independently of the CLI version.

```powershell
docker build -t linux-anything-audio:0.7 tests/linux-audio
docker build -t linux-anything-distribution:0.9 tests/linux-distribution/image
docker build -t linux-anything-packagers:0.9 tests/linux-distribution/tools
docker build -t linux-anything-release:0.9 tests/linux-distribution/runtime
```

Run the harness with the prepared files. Supply `-Windows` and `-Linux` to override the default CLI paths.

```powershell
./examples/yori/check.ps1 -Archive target/yori-source.zip
```

The script records on Windows, then starts the Linux container with networking disabled. The Linux runner imports the bundle, builds both variants, checks both verdicts and inspects the fixed binary's dependencies. It then packages a Debian artifact, installs it in a disposable root, replays the scenario and checks removal.

The script prints a fresh evidence directory under `target/`. Inspect `gate-broken.txt`, `gate.txt`, `deps.txt` and `smoke.txt`. In the recorded run the only runtime dependencies found were glibc and the Linux dynamic loader. The sandboxed install matched the baseline and removal left the test root clean.

## Limits of the assessment

The static scan of the upstream command reported ten findings and two warnings. Makefile analysis resolved only literal paths, and the C parser recovered from syntax errors around upstream macros. The port also needed code from `lib/hexdump.c`. Review the build and exercise real inputs even when the scanner finds few dependencies.
