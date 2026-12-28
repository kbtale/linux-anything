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
