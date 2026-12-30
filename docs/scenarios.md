# Scenario Configuration

`linux-anything` records and replays behavior using two TOML files in your project directory:

- `linux-anything.toml`: executable profiles (`original`, `linux`, etc.)
- `scenarios/*.toml`: test cases, observers, and comparison rules

Validate your config before running any binary:

```sh
linux-anything scenario check
```

## Profiles (`linux-anything.toml`)

```toml
[profiles.original]
tool = "myapp"
program = "C:\\build\\myapp.exe"
args = []
timeout_ms = 30000

[profiles.linux]
tool = "myapp"
program = "./build/myapp"
args = []
timeout_ms = 30000
```

Common profile fields:

| Field | Purpose |
| --- | --- |
| `tool` | Logical executable identifier referenced by scenario `run` commands |
| `program` | Binary path or command name on `PATH` |
| `script` | Optional script path when `program` is an interpreter |
| `args` | Fixed arguments prepended to every step |
| `track` | Extra files hashed into the profile identity |
| `timeout_ms` | Per-step timeout (`1` to `300000`, default varies by observer) |

## Scenarios (`scenarios/*.toml`)

```toml
id = "check"
capability = "cli"
observers = ["process"]

[[steps]]
run = ["myapp", "check"]
stdin = "hello"
expect_exit = 0
compare = "text-with-optional-final-newline"
```

Common step fields:

- `run`: command array starting with a profile's `tool` name
- `stdin`: input text sent to standard input
- `expect_exit`: required exit code on the baseline recording
- `compare`: stdout/stderr comparison mode (e.g. `text-with-optional-final-newline`, exact bytes)
- `files`: expected file outputs to hash and compare

## Desktop fidelity

A matching replay says the recorded observations agree. A desktop gate also requires evidence of the interface and its behavior. Use a required scenario with the `desktop` observer. Pin the expected coverage in `linux-anything.toml` before recording.

```toml
[desktop]
required_cases = ["desktop.fidelity"]
windows = ["Local Notes"]
controls = ["Document"]
buttons = ["Open"]
shortcuts = ["F2"]
```

A desktop `key` action accepts `PageUp` and `PageDown` as well as `Home`, `End` and the arrow keys. Observe the selected item or the preview before and after each key to verify what changed, including wraparound at either end of a list.

The [Local Notes scenario](../examples/desktop/checks/fidelity.toml) opens the same document by button and by keyboard. Each step reads the editor before and after the action. It also observes an exact rectangle of the window. Copy the scenario into the example’s `scenarios` directory to run it.

- Every observed or declared window needs at least one nonuniform visual check. Use zero channel tolerance and zero allowed changed pixels. Select meaningful regions that include the original layout, icons and content.
- Observe at least one named accessible control. Exercise both a shortcut and an accessible button. For each declared action, observe the same target and region before and after it within one step. A value, enabled state, read-only state or pixel change counts. A second input starts a new comparison.
- Use `files` for text or `binary_files` for base64 data, for example `binary_files = { "sample.bin" = "AP+A" }` above `[[steps]]`. Paths must be distinct and relative. Each decoded binary input is limited to 1 MiB. Fixtures travel in the recording, so use non-sensitive test data.
- Check `desktop_coverage.missing` in `diff --json` or `report --json`. A mismatch returns 1. An otherwise matching gate with insufficient evidence returns 3. Changing a pinned contract requires a new reference recording.

Without a contract the desktop observer and desktop capability names still trigger minimum checks. A detected Windows or macOS window dependency can also block an unscoped gate without desktop evidence. Explicitly scope a component test to report only that component. A passing encoder test does not verify a desktop app.

Coverage describes the selected windows, controls, actions and pixels. It cannot establish equivalence of unrecorded interactions. Include separate workflow checks for saved files, error paths, pointer input, other tabs and relevant display settings.

## Observers

| Observer | What it verifies |
| --- | --- |
| `process` | Exit code, stdout, and stderr |
| `filesystem` | Created, modified, and deleted file paths and contents |
| `preferences` | Windows Registry / macOS plist mapped against XDG/INI config |
| `service` | Loopback HTTP/IPC requests, replies, timeouts, and disconnects |
| `desktop` | UI Automation (Windows) / AT-SPI2 (Linux) interactions and visual diffs |
| `audio` | PCM16 WAV and MIDI output |
| `video` | FFmpeg-decoded frame and stream checks |
| `graphics` | Raw RGBA renders, f32 compute buffers, and typography bitmaps |
| `multimedia` | Audio plugin output, speech WAV, camera frames, and video decode |
| `enterprise` | Harness-owned auth, proxy, IPC, async I/O, restart, suspend, and locale checks |
| `hardware` | Virtual HID/USB endpoints, print/scan payloads, disconnect, and denial recovery |
