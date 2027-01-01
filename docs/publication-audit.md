# Inspect staged evidence

Run `linux-anything proof audit` at the repository root. It reads the index through Git, including partially staged files. It leaves the index and working files unchanged. Untracked files and commit history are outside the scan.

Findings include the one-based file position in `git ls-files --stage`, path and blob digests, a category, nesting depth and a line where available. Resolve the position privately. Reports omit filenames, matched strings and Git diagnostics.

The audit checks common machine paths, addresses, credentials and links, including text in ZIP members, percent encoding, base64, compressed streams and JSON. Repeat `--allow-host` to permit specific public HTTPS hosts. Links with credentials, a query, fragment or explicit port still require attention. Review opaque files and images manually. Pass `--reviewed` with a reviewed content digest. A single byte change requires a fresh review.

Unmerged entries, links, submodules, oversized files and incomplete scans require attention. Each staged blob is limited to 16 MiB, expanded content to 64 MiB, nested inspection to six levels and findings to the first hundred per file. An empty or unavailable index returns 3. Heuristic scanning can miss unfamiliar encodings or flag ordinary text. Inspect the final diff and images before publishing.
