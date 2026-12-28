from pathlib import Path
import json
import shutil
import subprocess
import tempfile


def cli(*args, code=0):
    proc = subprocess.run(["/bin/la", *args, "--json"], cwd=project, capture_output=True, text=True, timeout=160)
    assert proc.returncode == code, (args, proc.returncode, proc.stderr[-1000:], proc.stdout[-2200:])
    return json.loads(proc.stdout)


def gcc(*args):
    subprocess.run(["gcc", *args], cwd=project, check=True)


def write(path, text):
    file = project / path
    file.parent.mkdir(exist_ok=True, parents=True)
    file.write_text(text)


def setup():
    shutil.copytree("/example", project, dirs_exist_ok=True)
    shutil.copy("/harness/application.c", project / "linecheck.c")
    write("vendor/version", "1")
    write("share/linecheck/version", "1")
    write("count.c", "int count(int bytes){return bytes;}\n")
    write("format.c", "int format(int revision){return revision;}\n")
    write("linecheck.service", "[Unit]\nDescription=Show linecheck version\n[Service]\nType=oneshot\nExecStart=/usr/bin/linecheck version\n")
    write("linecheck.desktop", "[Desktop Entry]\nType=Application\nName=Linecheck\nExec=linecheck version\nTerminal=true\nIcon=linecheck\n")
    write("linecheck.svg", '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M1 8L6 13L15 2" stroke="green" fill="none"/></svg>')
    write("reference.py", (project / "reference.py").read_text().replace("revision, action = sys.argv[1:]", "from pathlib import Path\nrevision = Path(__file__).with_name('vendor').joinpath('version').read_text()\naction = sys.argv[-1]"))
    write("linux-anything.toml", '''[profiles.original]
program = "python3"
tool = "linecheck"
script = "reference.py"
track = ["vendor/version"]

[profiles.linux]
program = "./bin/linecheck"
tool = "linecheck"
track = ["lib/linecheck/libcount.so","lib/linecheck/plugins/format.so","share/linecheck/version","linecheck.desktop","linecheck.svg","linecheck.service"]
''')
    (project / "bin").mkdir()
    (project / "lib/linecheck/plugins").mkdir(parents=True)
    gcc("-fPIC", "-shared", "count.c", "-o", "lib/linecheck/libcount.so")
    gcc("-fPIC", "-shared", "format.c", "-o", "lib/linecheck/plugins/format.so")


def revision(number):
    evidence = {}
    config = Path("/harness/complex.toml").read_text().replace('version = "1.0.0"', f'version = "{number}.0.0"')
    if number == 3:
        config = config.replace('deb = ["libc6"]','deb = ["libc6", "coreutils"]')
    write("distribution.toml", config)
    if number == 1:
        baseline = "original"
        cli("record", "--id", baseline)
        cli("sync", "--init", baseline)
    else:
        if number == 2:
            write("vendor/version", "2")
        else:
            write("vendor/release.txt", "new packaging layout")
        pending = cli("sync", code=1)
        assert pending["affected_tasks"] == ["version"] and pending["preserved"]["count"] == f"build{number-1}"
        assert bool(pending["conflicts"]) == (number == 2)
        evidence["review"] = pending
        repeat = cli("sync", code=1)
        assert repeat["cached"] and repeat["candidate"] == pending["candidate"]
        evidence["repeated_scan"] = repeat
        baseline = pending["candidate"]
        cli("gate", "--run", f"build{number-1}", code=3)
        evidence["approval"] = cli("sync", "--accept", pending["review"])
        if number == 2:
            failure = cli("replay", "--baseline", baseline, "--id", "regression", code=1)
            evidence["behavioral_regression"] = failure
            assert failure["failed"] == 1
            assert cli("gate", "--run", "regression", code=1)["differences"][0]["field"] == "stdout"
            write("share/linecheck/version", "2")
            print("Behavioral regression detected", flush=True)
    gcc("-DSCHEMA=" + str(number), "linecheck.c", "-Llib/linecheck", "-lcount", "-ldl", "-Wl,-rpath,$ORIGIN/../lib/linecheck", "-o", "bin/linecheck")
    build = f"build{number}"
    cli("replay", "--baseline", baseline, "--id", build)
    cli("gate", "--run", build)
    if number == 1:
        for bad in [config.replace('mode = "0755"', 'mode = "4755"'), config.replace('target = "share/linecheck/version"', 'target = "../escape"'), config.replace('source = "linecheck.svg"', 'source = "reference.py"')]:
            write("distribution.toml", bad)
            cli("package", "--format", "deb", code=2)
        write("distribution.toml", config.replace('"libc6"', '"la-unavailable-dependency"'))
        cli("package", "--format", "deb", "--out", "missing.deb")
        missing = cli("smoke", "missing.deb", code=2)
        assert "la-unavailable-dependency" in missing["reason"], missing
    if number == 3:
        write("distribution.toml", config.replace('target = "share/linecheck/version"', 'target = "share/linecheck/renamed"'))
        cli("package", "--format", "deb", "--out", "broken.deb")
        failure = cli("smoke", "broken.deb", "--upgrade-from", "v2.deb", code=2)
        evidence["packaging_failure"] = failure
        assert "installed gate failed for version" in failure["reason"], failure
        print("Packaging-only failure detected", flush=True)
    write("distribution.toml", config)
    for kind in ("rpm", "pkgbuild", "deb", "flatpak", "nix", "appimage"):
        cli("package", "--format", kind, "--out", f"v{number}.{kind}")
    if number == 1:
        return
    snapshot = Path("/out") / str(number)
    shutil.copytree(project, snapshot)
    for kind in ("deb", "flatpak", "nix", "appimage"):
        policy = ["--allow-ostree-unpack"] if kind == "flatpak" else []
        smoke = cli("smoke", f"v{number}.{kind}", "--upgrade-from", f"v{number-1}.{kind}", *policy)
        if kind == "flatpak":
            assert smoke["sandbox_mode"] in ("bwrap", "ostree-unpack-only")
            artifact_path = smoke["artifact"]
            if smoke["sandbox_mode"] == "ostree-unpack-only":
                assert "sandbox unavailable" in cli("smoke", artifact_path, "--require-sandbox", code=2)["reason"]
            else:
                assert cli("smoke", artifact_path, "--require-sandbox")["sandbox_mode"] == "bwrap"
            print("Flatpak", smoke["sandbox_mode"], flush=True)
        phases = smoke["phases"]
        assert [p["phase"] for p in phases] == ["install", "remove", "install-prior", "interrupted", "rollback", "migrate", "upgrade", "remove-upgrade"]
        assert phases[3]["partial"] != phases[3]["before"] == phases[4]["restored"]
        assert phases[4]["export_sha256"] == phases[5]["export_sha256"]
        assert phases[5]["after"] == phases[7]["user_data_sha256"]
        assert (phases[6]["landlock"] or phases[6]["sandbox_mode"] == "bwrap") and len(phases[6]["files"]) == 6
        (snapshot / f"{kind}.json").write_text(json.dumps(smoke, indent=2))
        print(number, kind, "upgrade, interruption, rollback, migration and removal passed", flush=True)
    before = list((project / ".linux-anything").glob("run-*.json"))
    evidence["final_scan"] = cli("sync")
    assert evidence["final_scan"]["status"] == "unchanged"
    assert sorted(before) == sorted((project / ".linux-anything").glob("run-*.json"))
    evidence["recordings"] = sorted(p.name for p in before)
    (snapshot / "upstream.json").write_text(json.dumps(evidence, indent=2))


with tempfile.TemporaryDirectory() as directory:
    project = Path(directory)
    setup()
    for version in (1, 2, 3):
        revision(version)
