# From a Windows recording to a Linux replay

Pick a workflow with an observable result, such as saving a setting and reading it after a restart. The same scenario runs against two executable profiles. The application code and storage backend can differ.

```mermaid
flowchart TD
  subgraph W["Windows"]
    A["assess"] --> B["Define profiles and scenarios"]
    B --> C["scenario check"] --> D["record"] --> E["export"]
  end
  E -->|"Transfer windows.labundle"| F
  subgraph L["Linux"]
    F["import"] --> P["plan and next"]
    P --> H["Port and build the application"]
    H --> I["replay with a new ID"]
    I --> J["diff"] --> K{"gate"}
    K -->|"0"| M["Tested scope passed"]
    K -->|"1"| N["Fix the mismatch"] --> H
    K -->|"3"| O["Review stale or incomplete evidence"] --> I
  end
```

## Where should I start?

| What you have | First step |
| --- | --- |
| A source tree, even if it won't build | Run `linux-anything assess .` in the project root to find blockers and suggested tests. |
| An executable or installer | Run `linux-anything ingest app.exe` to inspect it without launching it. |
| A working Windows build | [Record a workflow](#record-on-windows) you want to preserve on Linux. |
| A Linux port and a Windows recording | [Replay on Linux](#build-and-replay-on-linux) and check the first difference. |

## Record on Windows

Install the same version of the CLI on both hosts. In the source project, run `linux-anything assess .`. Pick an OS dependency to exercise. Define an `original` profile for the Windows executable and a `linux` profile for the candidate in [linux-anything.toml](scenarios.md#profiles-linux-anythingtoml). Use the same logical tool name in both profiles and in your scenario.

Run these commands from the directory containing the profiles and `scenarios/`. Recording executes the configured program. Use a trusted build and disposable test data.

```sh
linux-anything scenario check
linux-anything record --profile original --id windows
linux-anything export windows
```

The last command previews the export. Review what the recording can contain before writing the file.

```sh
linux-anything export windows --out windows.labundle
```

Transfer the bundle to the Linux project directory. Bring the project, profiles and unchanged scenario files separately. Keep each host's `.linux-anything/` directory local.

## Build and replay on Linux

```sh
linux-anything import windows.labundle
linux-anything plan
linux-anything next
```

Use the task list to choose a platform dependency. Implement the native behavior, build the project with its own build system and check that the `linux` profile points to the resulting executable.

```sh
linux-anything replay --baseline windows --build linux --id candidate
linux-anything diff --run candidate
linux-anything gate --run candidate
```

A mismatch can make `replay` itself exit with `1`. Run `diff` and `gate` separately if your shell stops on errors. Check the first differing step and fix its cause. Rebuild, then use a new ID for all three commands. Keep the Windows baseline unchanged while debugging the port.

If the gate returns `3`, read the reason. A changed build calls for another replay. If a scenario changed, review the new contract and record it on Windows with a fresh baseline ID before comparing again. For configuration or execution errors, check the diagnostic and run `linux-anything doctor`.

## Try the settings example

Run `linux-anything assess examples/behavior` from the repository root. It flags `winreg` at [settings.py:12](../examples/behavior/settings.py#L12). The scenario tests whether the app remembers your theme after a restart.

Use fresh copies of [examples/behavior](../examples/behavior) with Python 3 available as `python` on each host. The profiles and [dark theme scenario](../examples/behavior/scenarios/dark.toml) are already defined. Work inside the example directory in each copy.

1. In the Windows copy, follow [Record on Windows](#record-on-windows). The original stores preferences in an isolated Registry key.
2. Transfer `windows.labundle` to the second copy. The two candidate profiles already exist, so you can go straight to import and replay.

```sh
linux-anything import windows.labundle
linux-anything replay --baseline windows --build broken --id broken
linux-anything diff --run broken
linux-anything gate --run broken
```

The broken profile passes `--forget`. Saving appears to succeed, but no value survives the restart. The first dark-theme difference is `preference: expected "dark", observed <unset>`. Both theme cases fail.

```sh
linux-anything replay --baseline windows --build linux --id fixed
linux-anything diff --run fixed
linux-anything gate --run fixed
```

The file-backed profile preserves both settings. You can also use a second Windows copy to try this locally. In that case the report reads `windows ... -> windows ...`. The profile name selects a storage implementation. The host determines the operating system.

To see why freshness matters, append a blank line to `settings.py` in the disposable candidate copy. Repeat `gate --run fixed` without replaying. The saved outputs still match, but the CLI reports `candidate or profile changed` and exits `3`.

For a compiled Windows-to-Linux example, see [Yori HexDump](../examples/yori/README.md).

## Assess a mixed project

From the repository root, run `linux-anything assess examples/mixed`. The [fixture](../examples/mixed) combines MSBuild, CMake, npm and node-gyp. Look for `DllImport` in `managed/Monitor.cs` and `GetCurrentDirectoryW` in `native/location.cpp`. The warning about dynamic include directories shows where the scanner needs help from someone familiar with the build.
