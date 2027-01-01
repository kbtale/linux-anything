# RTF export checks

Use `linux-anything proof document --input result.rtf --expected source.txt` with the exact UTF-8 text of the selected range. The text check equates CRLF with LF and preserves tabs, spaces and the final paragraph. The report keeps both raw digests. It checks declared, default and selected font identifiers separately from the visible text.

The decoder handles text exports with ANSI Western text, escaped literals, Unicode code units and fallbacks, font and color tables and common style controls. Malformed or unsupported content, including embedded objects, blocks the check. The check covers text fidelity and font references. Layout requires separate visual evidence.

Windows also loads a disposable copy in RichEdit. On other platforms supply `--reader` pointing to a trusted independent executable that accepts the document path and writes its exact text to standard output as UTF-8. A disagreement or undeclared font returns 1. Without a second reader an otherwise successful comparison returns 3. No comparison overrides a byte mismatch in a replay.
