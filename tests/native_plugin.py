import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile


def verify(binary, root, config, code):
    (root / "spec.json").write_text(json.dumps(config))
    if binary == "source":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/proof"))
        from plugin import execute
        status, data = execute(dict(host=root/"host", module=root/"plugin.so", contract=root/"spec.json"), "")
    else:
        result = sp.run([binary, "proof", "plugin", "--host", "host", "--module", "plugin.so",
                         "--contract", "spec.json", "--json"], cwd=root, capture_output=True, timeout=30)
        status, data = result.returncode, json.loads(result.stdout)
    assert status == code, (status, data)
    return data


with tempfile.TemporaryDirectory() as directory:
    p = Path(directory)
    (p / "plugin.c").write_text(r"""
#include <stdio.h>

int transform(FILE *doc, void (*notify)(const char *)) {
    notify("opened");
    int written = fputs("changed", doc);
    notify("saved");
    return written < 0;
}
""")
    (p / "host.c").write_text(r"""
#include <dlfcn.h>
#include <stdio.h>

static FILE *events;
static void notify(const char *name) { fprintf(events, "%s\n", name); }

int main(int argc, char **argv) {
    if (argc == 2) return 0;
    void *library = dlopen(argv[1], RTLD_NOW);
    if (!library) return 2;
    int (*transform)(FILE *, void (*)(const char *)) = dlsym(library, "transform");
    if (!transform) return 3;
    FILE *file = fopen(argv[2], "a");
    events = fopen(argv[3], "w");
    int status = transform(file, notify);
    fclose(file);
    fclose(events);
    dlclose(library);
    return status;
}
""")
    sp.run(["cc", "-fPIC", "-shared", "plugin.c", "-o", "plugin.so"], cwd=p, check=True)
    sp.run(["cc", "host.c", "-ldl", "-o", "host"], cwd=p, check=True)
    (p / "input").write_bytes(b"start")
    (p / "output").write_bytes(b"startchanged")
    cfg = dict(fixture="input", expected="output", events="events", callbacks=["opened", "saved"],
               exports=["transform"], args=["{module}", "{document}", "{events}"], control_args=["{document}"])
    binary = sys.argv[1]
    assert verify(binary, p, cfg, 0)["plugin"]["event_count"] == 2
    assert not verify(binary, p, dict(cfg, callbacks=["saved"]), 1)["plugin"]["callbacks_match"]
    assert verify(binary, p, dict(cfg, exports=["missing"]), 1)["status"] == "missing_exports"
    (p / "output").write_bytes(b"unexpected")
    assert not verify(binary, p, cfg, 1)["plugin"]["output_matches"]
    assert (p / "input").read_bytes() == b"start"
    print("Native plugin controls passed")
