# Application preservation

Run `linux-anything surface ORIGINAL --out inventory.json` before porting. The command reads local files without executing the application. Use `--json` for individual declarations, paths, lines, handlers and source details. The output file also contains SHA-256 hashes. It must be a new file.

WPF markup exposes command bindings and routed gestures, resource dictionaries, templates, controls, rendering options and data bindings. Follow the command resource key from a binding to its definition and keyboard gesture. Qt Designer and GTK Builder forms expose widgets and actions. The scanner also recognizes common Win32 resources, Windows Forms designer assignments, Qt and GTK calls and Electron menus. These line patterns can miss generated code, multiline expressions and runtime registrations, and can match inactive code. Review them against the running application.

The scan skips build and dependency directories, symlinks, non-UTF-8 input and sources over 8 MiB. Check warnings for unreadable formats and malformed markup. Discovery establishes where to look for behavior. Only replay can measure it.

## Review and pin the original

Run `linux-anything parity --init ORIGINAL` in the scenario workspace. Review the generated `parity.json` before the first recording. Each key identifies a feature with its source location and file digest. Group related declarations if they form one requirement. Add any missed behaviors, including end-to-end workflows, with their source file, hash and a descriptive name. Set each row's `cases` to the IDs of required scenarios that actually test it.

Commit the reviewed file and use the same bytes when recording and replaying. The original recording pins its digest. Preserve the original recording separately. Changing the requirements requires a new review and recording.

### Prove individual commands

For each `command`, `shortcut` or `drop` requirement, pin an `interaction` alongside `cases`. For example, the first step in [the fidelity example](../examples/desktop/checks/fidelity.toml) invokes Open as its second action.

```json
{
  "cases": ["desktop.fidelity"],
  "interaction": {"case": "desktop.fidelity", "step": 1, "action": 2}
}
```

Use one-based indices. Observe the same target before and after the action. The selected action has to cause a visible change in both recordings, with no intervening input. Compare exact RGB crops or accessible values, enabled state or read-only state. A passive observation cannot earn invocation credit. A shortcut must match the key combination and a drop requires a drag. Two commands cannot claim the same activation. A command and its shortcut can share one demonstration. Missing or unproven effects remain exercised at best. Check that the chosen action genuinely implements the named feature when reviewing the original contract.

## Map the Linux implementation

Create `parity-map.json` keyed by the IDs in the reviewed file. A mapping may name an implementation file or explain a blocker. For example, given two reviewed keys `theme` and `camera` the file could contain

```json
{
  "theme": {"path":"settings.py","strategy":"reimplemented"},
  "camera": {"blocked":"No capture device available on this host"}
}
```

Keep implementations inside the workspace. List the implementation paths in the candidate profile's `track` array unless they are already its program, script or library. Unchanged bytes are identified automatically. For changed files explicitly choose `adapted`, `native_replacement` or `reimplemented`. A change of extension with only an adaptation claim remains an unreviewed substitution. These are conservative indicators. Review the implementation and the case-to-feature mapping in the diff. A file hash alone cannot establish what code ran.

Run `linux-anything coverage --surface` before replay and `linux-anything coverage --run linux` afterwards. Coverage uses seven states.

| State | Evidence |
| --- | --- |
| discovered | Inventory only |
| missing | A map exists but the implementation is absent |
| blocked | A recorded obstacle to verification |
| implemented | A mapped file exists, with no linked execution yet |
| exercised | Ran a case but proof is partial, ineligible or unreviewed |
| divergent | At least one linked case differed |
| verified | All linked required cases matched with the expected observers, current inputs and eligible evidence |

UI requirements need desktop interaction or strict visual evidence. Settings, formats and background work require relevant observers. A complete gate requires every requirement, even when a replay is scoped. The map and implementation hashes are pinned to the replay. Changing them makes old evidence stale. An opt-in project cannot remove the contract and replay its original recording.

## Diagnose and share a replay

```sh
linux-anything visual diff --run linux --out comparison.html
linux-anything report --run linux --format html > report.html
linux-anything report --run linux --format markdown > report.md
```

Open the HTML offline. Move the slider across a recorded crop or turn on the difference view. Coordinates in the JSON bounds are relative to the crop. The page also gives window coordinates. Counts include every pixel change and separately count changes outside the scenario tolerance. The pattern is a geometric hint, never an explanation of cause. The visual command uses the comparison exit status. Only the gate checks eligibility.

HTML includes recorded pixels. Review screenshots, case names, blockers, font data and locale before sharing. No viewer service is needed. Reports identify both builds by digest and show the runner version. They retain nonzero status on failed, unverified or stale runs. Older recordings can lack rendering data. Linux collects available session, scaling and fontconfig settings and optional X11 root dimensions. Windows records available display, smoothing, theme, locale and system font information. These hints neither normalize images nor excuse differences.

## Record interaction, then observe its consequences

Windows UI Automation and Linux X11 support `catalog`, `resize`, `pointer` and `chord`. A catalog records the sorted names of visible, enabled buttons belonging to a window, including duplicates. Put one catalog after the observation you want to repeat. Inspect it before choosing any button, particularly in apps that modify files or send data.

```sh
linux-anything inspect buttons --case desktop.catalog
linux-anything scenario interact --recording buttons --case desktop.catalog --button Open --id desktop.open --out scenarios/open.toml
```

This creates a new scenario from the approved local case. It replaces the catalog with a unique, window-scoped invocation and repeats the preceding observation afterwards. Review the result, record it twice using the normal record command, and replay it on the candidate. No button is pressed during generation. See [catalog.toml](../examples/desktop/checks/catalog.toml) and [pointer.toml](../examples/desktop/checks/pointer.toml).

| Action | Additional fields |
| --- | --- |
| `wait` | `ms` from 1 through 5000, subject to the step timeout |
| `resize` | Window client `width` and `height` from 32 through 8192 |
| `pointer` | Client `x` and `y`, plus a `gesture` table |
| `chord` | `key` such as `Ctrl+A`, `Shift+Right`, `Shift+Tab` or `Ctrl+Shift+Left` |

Pointer kinds include `hover`, `click`, `double`, `right`, `drag` with destination x and y, `hold` with 1 to 2000 ms, and `wheel` with signed ticks up to 16. Use window names to resolve modal dialogs. Unsupported actions fail preflight on Wayland and macOS. Timed waits work on all desktop backends.

Use an isolated desktop. Windows pointer messages target the owned control at the given client location. Applications that require hardware or raw input may ignore them. Keyboard chords require foreground focus. X11 uses XTEST and checks the active window owner. Clipboard chords interact with the session clipboard. Use the [clipboard fixture](../examples/desktop/checks/clipboard.toml) only in a disposable session. The [X11 test](../tests/linux-desktop/gestures.sh) runs it alongside catalog and pointer scenarios. A gesture alone does not prove its effect. Assert an accessible value, file or image afterwards.

## Isolate an interaction failure

Run `linux-anything minimize different --out reduced.toml --budget 96` with both original and candidate profiles locally runnable. The reducer first reproduces the recorded behavior, then tries removing groups of actions, steps and fixtures. A desktop reduction must reproduce the same action, property, exit codes and exact before/after frames even if the action number changes. Surviving trials are run again for stability. An intermittent or unavailable original cannot be minimized this way.

The result reports before and after action counts and the new field index. The budget bounds the search and does not guarantee a globally shortest sequence. Review the new scenario before adding it as a regression test. The original evidence and failed gate are preserved.
