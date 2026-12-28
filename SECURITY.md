# Security Policy

`linux-anything` is designed to run locally and execute developer-configured binaries against recorded scenarios. Treat unfamiliar repositories and binaries as untrusted input.

## Trust Boundaries & Built-in Defenses

- **Local-only execution:** `linux-anything` performs no background network calls or telemetry during analysis, recording, replay, diffing, or gating.
- **Read-only MCP by default:** `linux-anything mcp` disables project writes and program execution unless `--allow-execution` is explicitly passed.
- **Workspace path pinning:** Pass `--workspace-root DIR` to `linux-anything mcp` (or use `linux-anything setup --project`, which sets it automatically) to reject path traversal outside the target workspace.
- **Untrusted-input scanning:** Run `linux-anything qualify scan --project . --fail-on-findings` before letting an AI agent work inside an unfamiliar repository to detect hidden Unicode, suspicious instruction patterns, and symlink escapes.
- **External sealed evaluation:** Use `linux-anything qualify seal` and `qualify verify` to keep reference baselines, scenarios, and verifier digests outside an agent's writable tree.
- **No `postinstall` scripts in npm distribution:** The `linux-anything` npm package resolves prebuilt platform binaries via `optionalDependencies` without executing download scripts during `npm install`.

## Reporting a Vulnerability

Please do not open a public issue for security vulnerabilities.

Report security issues privately via **GitHub Security Advisories** on the repository (`Security` tab -> `Report a vulnerability`), or contact the maintainer privately once a dedicated security contact address is listed in the repository profile.

Include:
- Version (`linux-anything --version`) and host OS/architecture
- Minimal reproduction steps and expected vs observed behavior
- Affected trust boundary (for example MCP path pinning, scenario sandbox, archive unpacking, or `qualify` vault verification)
