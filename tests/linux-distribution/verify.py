from pathlib import Path
import json
import shutil
import subprocess
import tempfile


def run(*args):
    return subprocess.check_output(args, text=True, cwd=project, timeout=90)


def cli(*args, code=0):
    result = subprocess.run(["/bin/la", *args, "--json"], capture_output=True, cwd=project, timeout=120)
    assert result.returncode == code, (args, result.returncode, result.stderr[-1300:], result.stdout[-900:])
    return json.loads(result.stdout)


def library(version):
    (project / "versions.map").write_text(version + " { global: leaf; };\n")
    run("gcc", "-fPIC", "-shared", "leaf.c", "-Wl,--version-script=versions.map", "-o", "libleaf.so")


def dependencies():
    (project / "leaf.c").write_text("int leaf(void){return 8;}\n")
    (project / "branch.c").write_text("extern int leaf(void); int branch(void){return leaf();}\n")
    (project / "main.c").write_text('extern int branch(void); int main(void){return branch();}\n')
    library("LEAF_1")
    run("gcc", "-shared", "-fPIC", "branch.c", "-L.", "-lleaf", "-Wl,-rpath,$ORIGIN", "-o", "libbranch.so")
    run("gcc", "main.c", "-L.", "-lbranch", "-Wl,-rpath,$ORIGIN", "-o", "test")
    audit = cli("deps", "test")
    assert any(edge["name"] == "libleaf.so" and "LEAF_1" in edge["versions"] for edge in audit["edges"])
    assert any("expected arm64" in issue for issue in cli("deps", "test", "--target", "linux-arm64", code=1)["issues"])
    (project / "empty").mkdir()
    missing = cli("deps", "test", "--sysroot", "empty", code=1)
    assert any("unresolved libc.so.6" in issue for issue in missing["issues"])
    library("LEAF_2")
    assert any("LEAF_1" in issue for issue in cli("deps", "test", code=1)["issues"])
    (project / "libleaf.so").unlink()
    assert any("unresolved libleaf.so" in issue for issue in cli("deps", "test", code=1)["issues"])
    run("musl-gcc", "-DRELEASE=1", "linecheck.c", "-o", "musl")
    assert cli("deps", "musl", "--target", "linux-x86_64-musl")["status"] == "resolved"
    cli("deps", "musl", "--target", "linux-x86_64", code=1)
    print("ELF inventory, architecture, glibc, musl, transitive dependencies and version changes passed", flush=True)


def release(rev):
    run("gcc", "-DRELEASE=" + str(rev), "-O2", "linecheck.c", "-o", "linecheck")
    config = project / "distribution.toml"
    config.write_text(config.read_text().replace('version = "1.0.0"', f'version = "{rev}.0.0"'))
    name = "source" if rev == 1 else "source2"
    original = "original" if rev == 1 else "updated"
    cli("record", "--id", name, "--profile", original)
    build = "build" + str(rev)
    cli("replay", "--baseline", name, "--id", build)
    cli("gate", "--run", build)
    assert cli("matrix", "--baseline", name)["status"] == "matched"
    for kind in ("deb", "rpm", "flatpak", "pkgbuild", "nix", "appimage"):
        artifact = f"linecheck{rev}.{kind}"
        receipt = cli("package", "--format", kind, "--out", artifact)
        assert receipt["version"] == f"{rev}.0.0"
        if kind == "deb":
            metadata = run("dpkg-deb", "-f", artifact, "Version").strip()
            assert metadata == f"{rev}.0.0"
        elif kind == "rpm":
            run("rpm", "--dbpath", str(project / "rpmdb"), "--initdb")
            metadata = run("rpm", "--dbpath", str(project / "rpmdb"), "-qp", "--qf", "%{VERSION}", artifact).strip()
            assert metadata == f"{rev}.0.0"
        elif kind == "appimage":
            assert run("env", "APPIMAGE_EXTRACT_AND_RUN=1", "./" + artifact, "version").strip() == str(rev)
        if rev == 2:
            prior = f"linecheck1.{kind}"
            policy = ["--allow-ostree-unpack"] if kind == "flatpak" else []
            smoke = cli("smoke", artifact, "--upgrade-from", prior, *policy)
            if kind == "flatpak":
                assert smoke["sandbox_mode"] in ("bwrap", "ostree-unpack-only")
                artifact_path = smoke["artifact"]
                if smoke["sandbox_mode"] == "ostree-unpack-only":
                    assert "sandbox unavailable" in cli("smoke", artifact_path, "--require-sandbox", code=2)["reason"]
                else:
                    assert cli("smoke", artifact_path, "--require-sandbox")["sandbox_mode"] == "bwrap"
                print("Flatpak", smoke["sandbox_mode"], flush=True)
            assert [p["phase"] for p in smoke["phases"]] == ["install", "remove", "install-prior", "upgrade", "remove-upgrade"]
            assert smoke["phases"][2]["baseline"] == "source"
            assert smoke["phases"][3]["baseline"] == "source2"
            assert len(smoke["phases"][3]["cases"]) == 2
            cli("smoke", artifact, "--upgrade-from", artifact, code=2)
            (project / "damaged").write_bytes((project / artifact).read_bytes()[:-16])
            cli("smoke", "damaged", code=2)
            print(kind, smoke["status"], [p["phase"] for p in smoke["phases"]], flush=True)


with tempfile.TemporaryDirectory() as directory:
    project = Path(directory)
    shutil.copytree("/example", project, dirs_exist_ok=True)
    dependencies()
    release(1)
    release(2)
    if Path("/out").is_dir():
        for entry in project.iterdir():
            if entry.name == ".linux-anything":
                shutil.copytree(entry, Path("/out") / entry.name)
            elif entry.is_file() and entry.name.startswith("linecheck"):
                shutil.copyfile(entry, Path("/out") / entry.name)
    cli("replay", "--baseline", "source2", "--case", "version", "--id", "scoped")
    cli("package", "--format", "deb", "--run", "scoped", code=2)
    cli("replay", "--baseline", "source", "--id", "failed", code=1)
    cli("package", "--format", "rpm", "--run", "failed", code=2)
    run("gcc", "-DRELEASE=3", "linecheck.c", "-o", "linecheck")
    cli("package", "--format", "deb", "--run", "build2", code=2)
    cli("smoke", "linecheck2.deb", code=2)
    library("LEAF_1")
    run("gcc", "-DRELEASE=2", "linecheck.c", "-L.", "-Wl,--no-as-needed", "-lbranch", "-Wl,-rpath,$ORIGIN", "-o", "linecheck")
    cli("replay", "--baseline", "source2", "--id", "linked")
    cli("package", "--format", "deb", "--run", "linked", "--out", "linked.deb")
    lost = cli("smoke", "linked.deb", code=2)
    assert "unresolved libbranch.so" in lost["reason"], lost
    assert not Path("/usr/bin/linecheck").exists()
    print("Scoped, failed, stale and altered releases rejected")
