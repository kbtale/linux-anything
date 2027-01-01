<p align="center">
  <a href="https://linux-anything.carlosblog.com">
    <img src="assets/banner.png" alt="linux-anything - Windows apps, native on Linux" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://linux-anything.carlosblog.com"><img src="https://img.shields.io/badge/site-linux--anything.carlosblog.com-e2f646?style=flat&amp;labelColor=0b2545" alt="Website" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-e2f646?style=flat&amp;labelColor=0b2545" alt="License: GPL-3.0-only" /></a>
  <a href="LICENSE-OUTPUT"><img src="https://img.shields.io/badge/output-0BSD-e2f646?style=flat&amp;labelColor=0b2545" alt="Generated output: 0BSD" /></a>
  <a href="https://ko-fi.com/kbtale"><img src="https://img.shields.io/badge/Ko--fi-Buy_me_a_coffee-e2f646?style=flat&amp;labelColor=0b2545&amp;logo=ko-fi&amp;logoColor=e2f646" alt="Buy me a coffee on Ko-fi" /></a>
</p>

<p align="center">
  <strong>Give your coding agent a Windows project. Get a native Linux application that still works.</strong>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#real-port-examples">Real port examples</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#frameworks-and-runtimes">Frameworks</a> ·
  <a href="#coverage">Coverage</a> ·
  <a href="#docs">Docs</a>
</p>

> What assumptions does this application make about its operating environment, and how can those assumptions be satisfied on Linux?

`linux-anything` finds Windows dependencies and records how the original app behaves. You or your agent port the code. The CLI replays the same scenarios on Linux and reports differences down to the step, file or byte.

## Quick start

From the root of your Windows project, install the CLI and run your first assessment.

```sh
npm install -g linux-anything
linux-anything assess .
```

You'll see Windows dependencies, migration blockers and suggested Linux alternatives, even if the project doesn't build yet.

**Using a coding agent?** Connect it to your project.

```sh
linux-anything setup --project
```

[Installation options](docs/cli-and-mcp.md#installation) · [Supported agents](docs/cli-and-mcp.md#supported-agents) · [Your first migration](docs/workflow.md)

<details>
<summary>Platform support and other ways to install</summary>

The npm launcher requires Node.js 18 or later. Prebuilt binaries target Windows x64 and GNU/Linux x64 and ARM64.

Use `cargo binstall linux-anything` for a prebuilt binary or `cargo install --locked linux-anything` to compile from crates.io. You can also [download a release](https://github.com/kbtale/linux-anything/releases) or [build from a checkout](docs/cli-and-mcp.md#build-from-a-checkout).

</details>

<details>
<summary>Verify your installation</summary>

With Python 3 available as `python`, you can test the CLI without a project or an agent.

```sh
linux-anything selftest
```

The test passes when the control matches and the CLI catches all eight deliberate changes. [How the self-test works](docs/cli-and-mcp.md#self-test)

</details>

<a id="a-real-port-example"></a>

## Real port examples

[Yori HexDump](examples/yori/README.md) prints a range of bytes from a file. We recorded the original Windows executable, ported the command to native Linux and deliberately shifted its starting offset by one byte. Both builds exited successfully on that input. **Only one printed the right bytes.**

![Step 3 of the Yori test. Windows printed 34567. The broken Linux build printed 45678 and failed the gate. The corrected build printed 34567 and passed.](assets/yori.svg)

The digits show the text column of the hex dump. The exit codes belong to `linux-anything gate`. The corrected Linux build matched the Windows recording across all six steps in [one scenario](examples/yori/scenarios/hexdump.toml), including a missing-file error. Both hosts were x86-64. The Debian package also passed an isolated install, replay and removal test.

[Reproduce the test and inspect the full difference](examples/yori/README.md). This result covers HexDump only, one command in the Yori suite.

[Awake for Linux](https://github.com/kbtale/awake-for-linux) ports standalone Microsoft PowerToys Awake to MATE on X11. All eight Windows scenarios matched. A [deliberately broken build](https://github.com/kbtale/awake-for-linux/blob/main/evidence/no-display.json) still blocked suspend and exited successfully, but omitted the request to keep the display on. Only the display test failed.

[ScreenToGif for Linux](https://github.com/kbtale/screentogif-linux) tests a desktop workflow. All ten GIF encoder cases matched. The full editor gate failed on 685 timeline pixels. The [preservation guide](docs/preservation.md) shows how to inventory the interface, record interactions and investigate a difference.

[LinuxPad++](https://github.com/kbtale/linuxpad-plus-plus) ports Notepad++ to GTK 3. All 39 recorded editing and input workflows matched, but the desktop gate failed. A plugin mismatch prompted [an independent check](https://github.com/kbtale/linuxpad-plus-plus#when-matching-windows-would-lose-information). LinuxPad++ recovered the original XML from all 22 SAML requests. The Windows plugin recovered it from 11.

## How it works

![On Windows, assess, record and export a baseline. Transfer it to Linux, import it, port and build the application, then replay, diff and gate. Fix mismatches and repeat until the tested scenarios pass.](assets/workflow.svg)

1. **Define the behavior.** Use `assess` to pick a workflow worth preserving. Describe the executables in `linux-anything.toml` and the inputs and observations in [scenario files](docs/scenarios.md).
2. **Record on Windows.** Run the original app with disposable test data and export the recording as a `.labundle`.
3. **Port on Linux.** Import the baseline. Use `plan` and `next` to pick a task. You or your agent replace the Windows dependency and build the native executable.
4. **Verify and repeat.** Replay the scenario, inspect the difference and fix the port. Give each replay a fresh ID so you can compare attempts.

Use the same CLI version on both hosts. [Follow the Windows and Linux commands](docs/workflow.md).

### What a passing gate means

`diff` compares saved results. `gate` also checks that the build, scenarios and required evidence are current. It rejects recorded compatibility fallbacks. **A pass covers the scenarios you ran, within their comparison rules.** Untested paths and unreported fallbacks can escape detection.

<details>
<summary>What else should I check before shipping?</summary>

- **Gaps in testing.** After `plan`, run `linux-anything coverage --unverified` to find capabilities that still need evidence.
- **Native dependencies.** Review recorded fallback use with `ledger` and inspect the Linux executable's shared libraries with `deps`.
- **Independent verification.** A project owner can use `qualify seal` and `qualify verify` to keep the reference data and verifier checks outside the agent's writable tree.
- **Installed behavior.** Use `smoke` to replay against the installed package. After an upstream update, check `drift` and review new recordings with `sync` before replaying again.

</details>

### What stays local?

The CLI analyzes, records, replays and compares locally, without telemetry or background network calls. Your agent and the programs you run may have their own network access. Review recordings before sharing them. A `.labundle` can contain test files, output and screenshots. [Security and permissions](SECURITY.md)

## Frameworks and runtimes

These checks identify dependencies in source trees (`assess`) and shipped applications (`ingest`). You or your agent still adapt the platform-specific code.

For packaged applications, see [installer analysis and .NET verification](docs/installer-verification.md) and the [v0.20.0 benchmarks](docs/benchmarks-0.20.0.md).

| Stack | What linux-anything can identify |
| --- | --- |
| **.NET** · C#, F#, VB.NET | MSBuild targets and references, WPF and Windows Forms flags, WinUI API references, P/Invoke, managed assemblies, WinRT metadata and selected XAML/BAML event handlers |
| **Node.js, Electron, NW.js** | npm dependencies, node-gyp targets, Node-API bindings, native add-ons, ASAR archives, NW.js bundles and Node single-executable applications |
| **Python** | Packaging files, Windows modules, `ctypes` calls, PyInstaller specs and bundles, and zipapps |
| **JVM** · Java, Kotlin, Scala | Maven and Gradle dependencies, sbt project scope, JAR contents, JNI/JNA references and bundled native libraries |
| **Qt and Flutter** | Qt modules in qmake projects and Qt 5/6 CMake links, Flutter declarations in Dart pub projects and Dart Win32 bindings |
| **Apple platforms** | Xcode and SwiftPM targets, AppKit, Cocoa and SwiftUI references, Mach-O dependencies and macOS app bundles |
| **Native C/C++, Rust and Go** | Build targets, Cargo and Go module dependencies, OS-specific imports, native library calls and selected ABI layouts |
| **Ruby, PHP, Lua, PowerShell and Zig** | Targeted Registry, Windows service, DLL-loading and foreign function calls, depending on the language |

<details>
<summary>More project formats, scripts and platform APIs</summary>

- **Build files and inventory.** CMake, Make, Meson, MSBuild, compilation databases, Bundler, Composer, LuaRocks, Zig, Delphi, Lazarus, VB6, DUB, Nimble, Julia, Perl and Tcl. Some manifests only establish which files belong to a project.
- **Distributed files.** PE executables and DLLs, MSI packages, ZIP archives and scripts in PowerShell, Batch, VBScript, shell, Python and JavaScript. Use `deps` for Linux ELF libraries.
- **Platform APIs.** Selected Windows, macOS and Linux calls for desktop UI, graphics, audio, MIDI, video, credentials, services and hardware. [See the API groups and inspection limits](docs/cli-and-mcp.md#frameworks-and-runtimes).

</details>

## Coverage

**Can I use it with another language?** Yes. You can record and replay a runnable program even without a dedicated source scanner. The available checks depend on what your scenarios can exercise and observe.

- **Source and builds.** [32 languages](docs/language-results.md) across 11 syntax analyzers, 11 binding scanners and 10 inventory profiles. Inventory identifies project structure. A clean scan can still miss dependencies.
- **Platforms.** The main workflow goes from Windows to Linux. macOS recording is experimental. Run `linux-anything doctor` on each host to check the local environment.

<details>
<summary>What can the 11 observers check?</summary>

| Area | Evidence |
| --- | --- |
| Process, filesystem and preferences | Exit codes, output bytes, file contents and settings across restarts |
| Services and desktop | Requests, timeouts, accessibility actions and visual differences |
| Audio, video, graphics and multimedia | WAV samples, MIDI events, decoded frames, rendered pixels and compute buffers |
| Enterprise and hardware | Authentication, proxies, locale behavior and virtual device faults |

[Desktop preservation](docs/preservation.md) · [Observer reference](docs/scenarios.md#observers) · [Example projects](examples)

</details>

## Docs

[Porting guide](docs/workflow.md) · [CLI and MCP](docs/cli-and-mcp.md) · [Scenarios](docs/scenarios.md) · [Language coverage](docs/language-results.md) · [Agent guide](https://linux-anything.carlosblog.com/llms.txt) · [Contributing](CONTRIBUTING.md)

<details>
<summary>All CLI commands by task</summary>

| Task | Commands |
| --- | --- |
| Set up a workspace | `doctor` `setup` `mcp` `init` |
| Understand the project | `assess` `analyze` `graph` `explain` `rules` `traps` `discover` |
| Inspect binaries and devices | `ingest` `abi` `deps` `hardware` `audio-devices` |
| Plan and coordinate changes | `plan` `status` `next` `decide` `handoff` |
| Record and transfer behavior | `scenario` `record` `inspect` `export` `import` |
| Verify the port | `replay` `diff` `gate` `coverage` `report` `qualify` |
| Investigate edge cases | `selftest` `probe` `fuzz` `minimize` |
| Track and remove fallbacks | `bridge` `ledger` `replace` `rollback` `retire` |
| Work from binaries | `recompile` `cleanroom` |
| Ship and follow upstream | `package` `smoke` `matrix` `drift` `sync` |

Run `linux-anything <command> --help` for arguments and options. Add `--json` for machine-readable output.

</details>

## Support

If `linux-anything` saves you time, you can [buy me a coffee on Ko-fi](https://ko-fi.com/kbtale).

## License

[GPL-3.0-only](LICENSE) for linux-anything. [0BSD](LICENSE-OUTPUT) for generated adapters, recompiler output, scaffolds and configs. © [Carlos Bolívar](https://github.com/kbtale). Ports and generated code in your repository are yours.

Inspired by [rust-anything](https://github.com/erkamyaman/rust-anything).
