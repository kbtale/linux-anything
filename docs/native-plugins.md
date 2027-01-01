# Native plugin checks

Run `linux-anything proof plugin --host editor --module transform.so --contract spec.json` only with trusted executables and fixtures. The host executes native code with your permissions. Use a disposable desktop for GUI tests. Linux needs nm and Windows needs dumpbin on PATH.

```json
{
  "fixture": "before.txt",
  "expected": "after.txt",
  "exports": ["transform"],
  "args": ["{module}", "{document}", "{events}"],
  "control_args": ["{document}"],
  "events": "events.log",
  "callbacks": ["opened", "saved"]
}
```

Files come from the contract directory. Commands receive the absolute path to a fresh document copy. Each token must occupy an entire argument. The event log is relative to the temporary working directory. A plugin writing under XDG_CONFIG_HOME can use an events path starting with `XDG_CONFIG_HOME/`. Each log line represents a single callback. Supply `--driver interact.py` to send the same inputs and close the host in each run. It receives the host PID.

The control must leave the input unchanged and emit no events. The enabled run must produce the exact expected bytes and ordered callback sequence. Both require successful termination. An absent symbol reader blocks verification. Hashes identify both binaries, the contract, the driver and the compared files. This measures the specified workflow only.
