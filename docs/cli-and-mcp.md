# CLI and MCP Reference

Run `linux-anything --help` for the core workflow or `linux-anything <command> --help` for flags on any subcommand. Add `--json` to any command for machine-readable output.

## Installation

Install the same version on the Windows and Linux hosts. Prebuilt binaries target Windows x64 and GNU/Linux x64 and ARM64.

| Method | Command |
| --- | --- |
| npm (Node.js 18 or later) | `npm install -g linux-anything` |
| Cargo binstall | `cargo binstall linux-anything` |
| Build from crates.io | `cargo install --locked linux-anything` |

The npm launcher uses an optional dependency for the native binary. Keep optional dependencies enabled. For a standalone installation, download the archive for your platform from [GitHub Releases](https://github.com/kbtale/linux-anything/releases), extract it and put the executable on your `PATH`.

Run `linux-anything --version` to check each host. To upgrade an npm installation, run `npm install -g linux-anything@latest`.

### Build from a checkout

Install [Rust](https://rustup.rs/) with edition 2024 support and a [C/C++ toolchain](../CONTRIBUTING.md#local-development) for the source parsers.

```sh
git clone https://github.com/kbtale/linux-anything.git
cd linux-anything
cargo install --locked --path .
```

To upgrade, update the checkout and rerun the install command. Run `linux-anything doctor` to check local prerequisites.

## Core Commands

| Command | Purpose |
| --- | --- |
| `setup` | Register the MCP server and workflow skill for coding agents |
| `init` | Initialize `linux-anything.toml` and `scenarios/` in a project |
| `assess` | Group active OS dependencies and highlight migration blockers |
| `plan` | Generate or refresh the migration task graph |
| `record` | Run the baseline profile and save immutable evidence |
| `replay` | Run a candidate profile against a saved baseline |
| `diff` | Compare stored runs without executing either application |
| `gate` | Enforce matching evidence plus current build and scenario identities |
| `mcp` | Serve MCP tools over stdio |
| `doctor` | Check embedded parsers, runtime capabilities, and prerequisites |

## Additional Command Groups

- **Analysis & inspection:** `analyze`, `graph`, `explain`, `rules`, `traps`, `abi`, `ingest`, `deps`, `hardware`, `discover`, `audio-devices`
- **Migration & agent workflow:** `status`, `next`, `decide`, `handoff`, `bridge`, `ledger`, `replace`, `rollback`, `retire`
- **Scenarios, review & fuzzing:** `scenario`, `export`, `import`, `inspect`, `coverage`, `probe`, `report`, `fuzz`, `minimize`, `selftest`
- **Distribution & upstream sync:** `package`, `smoke`, `matrix`, `drift`, `sync`
- **Binary-only & qualification:** `recompile`, `cleanroom`, `qualify`

## Independent verification

Use `linux-anything proof` to investigate a difference without changing the replay verdict.

| Command | What it checks |
| --- | --- |
| [stability](stability.md) | Which observations vary between runs |
| [corpus](corpus.md) | Structured input variants and malformed controls |
| [check](proof.md) | Both implementations against independent answers |
| [review](decisions.md) | A signed decision bound to the observed difference |
| [menus](menus.md) | Commands exposed by a running application |
| [plugin](native-plugins.md) | Exports, event order and document changes |
| [document](document.md) | RTF structure and text fidelity |
| [isolate](isolation.md) | GUI workflows on a disposable display |
| [audit](publication-audit.md) | Staged evidence and encoded fixtures |
| [regress](port-regressions.md) | Recorded cases and native port workflows |

The corpus, menus, plugin, document, isolate, audit and regress commands require Python on PATH as `python` on Windows or `python3` on Linux.

## Self-test

Run `linux-anything selftest` with Python 3 available as `python`. The CLI records a small program in a temporary workspace, replays a matching control and checks eight deliberately altered versions.

Seven versions change the exit code, standard output, standard error, a saved preference or the files left on disk. The eighth produces the expected result but logs a compatibility fallback. Replay matches, and `gate` rejects the run because of that fallback.

A successful test exits with `0` and reports `"control":"matched"` and `"count":8`. This checks the local verifier. To test your application, [record and replay its own scenarios](workflow.md).

## Frameworks and runtimes

Start with the files you have. The [stack overview](../README.md#frameworks-and-runtimes) lists the frameworks, languages and bundle formats. Run the following from a checkout to see how a mixed application appears in the report.

```sh
linux-anything assess examples/mixed --json
```

In `targets`, look at each target's `frameworks` array. The `Monitor` target uses .NET, `desktop-shell` uses Electron and `desktop` is a native add-on. In `findings`, follow `DllImport` to `managed/Monitor.cs`. Check `warnings` too. The analyzer leaves dynamic include directories unresolved.

| Input | What to inspect |
| --- | --- |
| Project directory | `assess` groups findings by capability. `graph` traces supported calls across files and some language boundaries. |
| Compiled app or bundle | `ingest` reads supported metadata, imports, embedded files and entry points without running the app. Review opaque items and warnings. |
| Native interface | `abi` checks selected C/C++ layouts and caller declarations in Python `ctypes`, Rust `#[repr(C)]` and C# sequential `StructLayout`. |
| Linux executable | `deps` resolves ELF libraries and reports dependency issues. Runtime-loaded plugins may require explicit declarations. |

### Project detection and its limits

- **.NET** reads `.csproj`, `.fsproj` and `.vbproj` targets, framework names and references. `UseWPF` and `UseWindowsForms` identify desktop projects. A C# reference to `Microsoft.UI.Xaml` is a WinUI clue. Assembly inspection can find P/Invoke, WinRT metadata and selected XAML/BAML event bindings. It does not translate the UI.
- **Node.js and Python** can cross into native code through Node-API add-ons and `ctypes`. Literal loader arguments help resolve the target. Computed names can require manual review. Electron, NW.js, Node SEA, PyInstaller and Python zipapps each have separate bundle checks.
- **JVM projects** expose Maven artifact IDs and literal Gradle dependencies. A `build.sbt` file helps associate sources with a project. JAR checks look for JNI/JNA references and native libraries.
- **Qt and Flutter** have build-level detection. Look for qmake `QT` modules or linked `Qt::`, `Qt5::` and `Qt6::` targets, and for `flutter:` in `pubspec.yaml`. Exercise the actual interface with a desktop scenario.
- **Apple projects** expose selected Xcode and SwiftPM targets. Mach-O and `.app` inspection can identify linked frameworks. Compiled asset catalogs may remain opaque. Native macOS recording is experimental.

### Platform API groups

Run `linux-anything rules --json` for the exact API names and migration advice in your installed version. The groups below describe static signals. A matching symbol alone cannot establish that a backend works on Linux.

| Area | Windows | Apple | Linux |
| --- | --- | --- | --- |
| Desktop and settings | Win32, WPF, Windows Forms, WinUI, Registry, shell and IME | AppKit, Cocoa, SwiftUI, UserDefaults and Core Foundation preferences | GTK and GSettings |
| Graphics, compute and text | Direct3D 11/12, DXGI, DirectML, DirectWrite and GDI | Metal, MetalKit, Metal Performance Shaders, Core Text, Core Graphics and ColorSync | Vulkan, FreeType and Fontconfig |
| Audio, MIDI and plugins | WASAPI, WinMM, SAPI | Core Audio, Core MIDI, Audio Units and speech APIs | PipeWire, JACK and ALSA |
| Video and capture | Media Foundation | AVFoundation | V4L2 and VA-API |
| System services and credentials | COM, Winsock, WinHTTP, SSPI, Credential Manager and DPAPI | XPC and Keychain | sd-bus, libsecret, GSSAPI and io_uring |
| Devices and documents | SetupAPI, WDF, WinUSB, HID, Windows printing, WIA and TWAIN | IOKit, IOHID, printing and Image Capture | libusb, HIDAPI, udev, CUPS and SANE |

Plugin rules also recognize VST3 and CLAP entry points. For runtime evidence, choose [observers](scenarios.md#observers) that measure the behavior you need. For example, use a preferences check to verify persistence after replacing Registry access, or compare rendered frames after a graphics port.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success or matching behavioral gate |
| `1` | Behavioral difference or failed gate |
| `2` | Invalid input, configuration error, or runtime failure |
| `3` | Incomplete or stale evidence, or no analyzable sources |

For example, changing the candidate after a successful replay invalidates its gate. Inspect the diagnostic, rebuild if needed and replay with a new ID. See the [two-host walkthrough](workflow.md) for a working example.

## MCP Server

`linux-anything mcp` runs read-only by default over stdio.

- `--allow-execution`: enable project writes and program execution tools
- `--workspace-root DIR`: restrict path arguments to `DIR`
- `--authorize FILE`: attach an owner authorization grant for protected paths

### Supported agents

Run `linux-anything setup --project` in your project root to install the workflow skill and register a read-only MCP server for detected clients. Add `--dry-run` to preview changes or omit `--project` for user-wide setup. [Other agents](#other-agents) can connect over stdio or run the CLI directly.

| Client | Global MCP config | Global skill / plugin |
| --- | --- | --- |
| Antigravity | `~/.gemini/config/plugins/linux-anything/mcp_config.json` | `~/.gemini/config/plugins/linux-anything/skills/linux-anything/SKILL.md` |
| Claude Code | `~/.claude.json` | `~/.claude/skills/linux-anything/SKILL.md` |
| T3 Code | `~/.t3/userdata/settings.json` | `~/.t3/skills/linux-anything/SKILL.md` |
| Cursor | `~/.cursor/mcp.json` | `~/.cursor/skills/linux-anything/SKILL.md` |
| VS Code / Copilot | `Code/User/mcp.json` (`servers`) | `~/.copilot/skills/linux-anything/SKILL.md` |
| Zed | `zed/settings.json` (`context_servers`) | `~/.agents/skills/linux-anything/SKILL.md` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | `~/.codeium/windsurf/skills/linux-anything/SKILL.md` |
| Codex | `~/.codex/config.toml` | `~/.codex/skills/linux-anything/SKILL.md` |
| Cline | `~/.cline/data/settings/cline_mcp_settings.json` | `~/.cline/skills/linux-anything/SKILL.md` |
| Roo Code | `rooveterinaryinc.roo-cline/settings/mcp_settings.json` | `~/.roo/skills/linux-anything/SKILL.md` |
| Kiro | `~/.kiro/settings/mcp.json` | `~/.kiro/skills/linux-anything/SKILL.md` |
| Gemini CLI | `~/.gemini/settings.json` | `~/.gemini/skills/linux-anything/SKILL.md` |
| OpenCode | `~/.config/opencode/opencode.json` | `~/.config/opencode/skills/linux-anything/SKILL.md` |

`setup` also installs the shared cross-agent skill at `~/.agents/skills/linux-anything/SKILL.md` (or `.agents/skills/linux-anything/SKILL.md` with `--project`) so other skill-aware agents discover it automatically. On Windows, VS Code and Zed global configs live under `%APPDATA%\Code\User` and `%APPDATA%\Zed` (macOS: `~/Library/Application Support/Code/User` and `~/Library/Application Support/Zed`; Linux: `~/.config/Code/User` and `~/.config/zed`).

Pass `--project` to install into the current repository with `--workspace-root` pinned automatically. Existing shared configs are backed up once to `<file>.linux-anything.bak` before editing.

Use `linux-anything setup --status` to inspect detection. To target one client, preview its configuration with `linux-anything setup --client antigravity --project --dry-run`. Remove `--dry-run` to apply. Use the same client and scope with `--remove` to unregister it.

In a trusted project, `linux-anything setup --project --allow-execution` lets MCP write files and run configured programs.

Try this first prompt with your agent.

> Use linux-anything to assess this project. Show me the Windows dependencies with file locations, suggest native Linux equivalents, and propose one scenario to record on Windows and replay on Linux. Wait for approval before changing files or running the app.

## Other agents

If your client can launch a local MCP server over stdio, set its command to `linux-anything` and pass `mcp` as the first argument. Use the project directory as the working directory. For clients that accept an `mcpServers` object, a minimal configuration is

```json
{
  "mcpServers": {
    "linux-anything": {
      "command": "linux-anything",
      "args": ["mcp", "--workspace-root", "."]
    }
  }
}
```

If the client starts in a different directory, replace `.` with the absolute project path. If it cannot find the CLI, supply the absolute executable path. Manual registration starts the server. You can separately give the agent the [workflow skill](../skills/linux-anything/SKILL.md).

An agent with shell access can run `linux-anything assess . --json` directly. The MCP server's read-only default applies only to commands exposed over MCP. You can also [run the workflow yourself](workflow.md) without an agent.
