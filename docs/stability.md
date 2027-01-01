# Repeatability

Run `linux-anything proof stability --profile original --trials 5 --json` before recording. Use `--case` to select a scenario or capability. Repeat with the Linux profile. This executes configured applications with the usual scenario permissions and fresh fixtures.

Each attempt lists a digest of its observations, file hashes, stream hashes, exit codes, assertion status and fields differing from the first trial under the scenario's comparison rules. A changing digest alone can reflect a field outside those rules. The diagnostic continues to later cases on mismatches and exits 1 for instability or failed assertions. Execution errors exit 2. It never writes a baseline or chooses a majority output. Keep reports private if file names reveal sensitive information.
