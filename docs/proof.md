# Independent checks

A replay answers whether two executions matched. A separate requirement can detect an error even when both sides produced the same bytes.

Run `linux-anything proof check --run port --rules answers.json --json` on the replay host. The rules file is a JSON array. Each rule contains a recorded `case`, a one-based `step`, a `field` of `stdout`, `stderr` or `filesystem/relative/path`, a lowercase `expected_sha256` of the exact bytes, and a `requirement` explaining where the expected answer comes from. Derive it before inspecting candidate output. Keep the file under independent review. A digest alone cannot establish that its author chose the right answer.

The checker validates both stored bundles, current scenarios and candidate identity. Missing observations, duplicate rules and stale inputs are errors. Exit 1 indicates disagreement, an unmet answer or recorded fallback. Exit 0 covers the supplied checks only. Always run the separate gate. A result of `original_only_violation` is a hypothesis for review. The checker never changes the baseline, approval or gate.
