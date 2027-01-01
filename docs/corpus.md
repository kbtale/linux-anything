# Portable structured fixtures

Run `linux-anything proof corpus --input request.xml --out scenarios --tool editor --arg "SAML Decode"` in a new scenario workspace. The command uses the Python standard library and never runs the application. Use UTF-8 XML without a DTD. Each case passes `sample.txt` and any extra arguments to the selected tool. The input contains URL-escaped Base64 of a raw DEFLATE stream.

Transfer the generated directory intact between hosts. The manifest pins each scenario, input and expected decoded bytes. Use `scenario check`, record and replay as usual. For an in-place decoder use the expected digest for `filesystem/sample.txt` in [independent checks](proof.md). A null digest marks a malformed control. Check its rejection and unchanged input separately.

The generator tries four compression settings and adds namespace and Unicode variations when applicable. Compression settings can produce identical bytes. Each XML variation has its own expected bytes. Review prefix-sensitive content, names, signatures and normalization before treating variants as equivalent. This tool checks transport decoding only. Changes to signed XML may invalidate signatures.
