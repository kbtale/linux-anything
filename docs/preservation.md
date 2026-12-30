# Application preservation

Run `linux-anything surface ORIGINAL --out inventory.json` before porting. The command reads local files without executing the application. Use `--json` for individual declarations, paths, lines, handlers and source details. The output file also contains SHA-256 hashes. It must be a new file.

WPF markup exposes command bindings and routed gestures, resource dictionaries, templates, controls, rendering options and data bindings. Follow the command resource key from a binding to its definition and keyboard gesture. Qt Designer and GTK Builder forms expose widgets and actions. The scanner also recognizes common Win32 resources, Windows Forms designer assignments, Qt and GTK calls and Electron menus. These line patterns can miss generated code, multiline expressions and runtime registrations, and can match inactive code. Review them against the running application.

The scan skips build and dependency directories, symlinks, non-UTF-8 input and sources over 8 MiB. Check warnings for unreadable formats and malformed markup. Discovery establishes where to look for behavior. Only replay can measure it.

## Review and pin the original

Run `linux-anything parity --init ORIGINAL` in the scenario workspace. Review the generated `parity.json` before the first recording. Each key identifies a feature with its source location and file digest. Group related declarations if they form one requirement. Add any missed behaviors, including end-to-end workflows, with their source file, hash and a descriptive name. Set each row's `cases` to the IDs of required scenarios that actually test it.

Commit the reviewed file and use the same bytes when recording and replaying. The original recording pins its digest. Preserve the original recording separately. Changing the requirements requires a new review and recording.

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
