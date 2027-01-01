# Port regressions

`linux-anything proof regress --project fq=./fq --project awake=./awake` validates the recorded Windows scenarios in fresh workspaces. It checks the pinned case definitions and repeat counts and passes each bundle through the normal importer. An import checks recorded evidence only. Compare the reported bundle digest with a trusted copy before accepting its provenance.

Add `--native` on Linux to run the corresponding builds and probes. Only enable this for trusted projects. The runner copies the inputs and build outputs into temporary workspaces, runs scenario validation, replays each baseline and invokes the strict gate. It never modifies a port's evidence. Use the same dependencies and environment as the port's own tests.

| Suite | Directory to supply | Native workflow |
| --- | --- | --- |
| yori | Staged project containing windows.labundle, scenarios and both compiled binaries | Reject the deliberately broken offset then compare the repaired hex dump |
| fq | Built fq project | File selection, dates, Unicode, output and errors |
| screentogif | Built ScreenToGif project with Mono | GIF encoder only, with explicit GIF scope |
| awake | Built Awake project with session test dependencies | Timer, process, display and session behavior |
| linuxpad | Built LinuxPad++ project with Xvfb and xdotool | Editing actions, file encodings and undo |
| compressed | Same LinuxPad++ directory | Compressed SAML plugin action |

Use one or more `--project` arguments and choose the host appropriate to each suite. Only selected suites are measured. An editor replay can match every action and still lack desktop evidence. A compressed input decoded by just one implementation still diverges. Neither outcome counts as native parity. The command returns 1 for differences or invalid references and 3 for missing prerequisites or incomplete gates.

Run `python3 tests/port_live.py target/debug/linux-anything fq=./fq` to exercise the importer and native replay together. The test takes the same suite assignments without the flag. It checks the case counts, control results and strict verdicts. For the two editor suites it asserts that the missing desktop evidence and both compressed-input differences remain visible.
