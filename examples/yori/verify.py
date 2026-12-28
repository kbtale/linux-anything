from pathlib import Path
import subprocess
import shutil
import tempfile
import json

evidence = Path("/evidence")


def la(*args, expected=0):
    proc = subprocess.run(["/bin/la", *args], cwd=work, text=True, capture_output=True, timeout=90)
    log = "$ linux-anything " + " ".join(args) + "\n" + proc.stdout + proc.stderr + f"[exit {proc.returncode}]\n"
    key = args[0] + ("-broken" if "broken-run" in args else "")
    (evidence / (key + ".txt")).write_text(log)
    if proc.returncode != expected:
        raise RuntimeError(log[:2000])
    print(key, proc.returncode, flush=True)
    return proc.stdout


with tempfile.TemporaryDirectory() as root:
    work = Path(root)
    for name in ("scenarios", "linux-anything.toml", "distribution.toml", "migration.toml", "port.py", "posix.c"):
        source = Path("/port") / name
        if source.is_dir():
            shutil.copytree(source, work / name)
        else:
            shutil.copyfile(source, work / name)
    subprocess.run(["python3", "port.py", "/upstream"], cwd=work, check=True)
    la("import", "/evidence/windows.labundle")
    la("plan")
    la("next")
    source = (work / "posix.c").read_text()
    broken = source.replace("ctx.OffsetToDisplay=number(argv[++i]);", "ctx.OffsetToDisplay=number(argv[++i])+1;")
    assert broken != source
    (work / "off-by-one.c").write_text(broken)
    for name, file in [("broken", "off-by-one.c"), ("yori-hex", "posix.c")]:
        subprocess.run(["gcc", "-O2", "-std=gnu11", "-Wall", file, "-o", name], cwd=work, check=True)
    la("replay", "--baseline", "windows", "--build", "broken", "--id", "broken-run", expected=1)
    la("diff", "--run", "broken-run", expected=1)
    la("gate", "--run", "broken-run", expected=1)
    la("replay", "--baseline", "windows", "--build", "linux", "--id", "fixed")
    la("diff", "--run", "fixed")
    la("gate", "--run", "fixed")
    la("deps", "yori-hex")
    la("package", "--format", "deb", "--run", "fixed", "--out", "yori-hex.deb")
    result = json.loads(la("smoke", "yori-hex.deb", "--require-sandbox", "--json"))
    assert result["status"] == "passed" and result["phases"][0]["landlock"]
    shutil.copytree(work, evidence / "linux")
