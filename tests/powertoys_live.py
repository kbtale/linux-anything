import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


SETUP = "85fd478a7bfe3aa88106881a099eb59895242035dcba013c0167475cf556b8f7"
DATABASE = "8dd8a9b904304c7f0e088855601b8c5456c5665b114b33e7271bf32779b66af0"
INVENTORY = "fdd0d01b985d1cd34d1c26b6bebf7c2a3f6e5f7972bd355b69c57c292b60ed26"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def verify(binary, installer, destination):
    require(digest(installer) == SETUP, "Expected PowerToys 0.103.3622.0 machine-wide x64 setup")
    destination.mkdir()
    isolated = destination / "empty-path"
    isolated.mkdir()
    tree = destination / "tree"

    def ingest(report, *args):
        output = destination / report
        with output.open("wb") as out:
            subprocess.run([binary, "ingest", *args, "--json"], check=True,
                           env=dict(os.environ, PATH=str(isolated)), stdout=out)
        return json.loads(output.read_bytes())

    result = ingest("setup.json", installer, "--unpack", tree)
    artifact, = result["artifacts"]
    require(artifact["kind"] == "wix-burn", "Missing Burn metadata")
    require(digest(tree / "containers/installer.msi") == DATABASE, "Incorrect nested MSI")
    cabinets = artifact["msi"]["embedded_cabs"]
    require(sorted(len(cab["files"]) for cab in cabinets) == [265, 290, 348, 437, 705, 886],
            "Unexpected cabinet inventory")
    require(not any(o["kind"].startswith("msi-cab") for o in result["opaque"]), "Incomplete cabinet")

    verified = ingest("verify.json", "--verify", tree)
    require(verified["status"] == "verified" and verified["source_sha256"] == SETUP, "Bad provenance")
    entries = json.loads((tree / "provenance.json").read_bytes())["entries"]
    require(len(entries) == verified["files_verified"], "Incomplete verification")
    records = []
    for entry in entries:
        if not entry["path"].startswith("extracted/"):
            continue
        prefix, cabinet, key = entry["origin"].rsplit("!", 2)
        require(prefix.endswith("!attached-1.cab!a2"), "Missing container origin")
        path = entry["path"].removeprefix("extracted/")
        records.append(f"{cabinet}!{key}\t{path}\t{entry['size']}\t{entry['sha256']}\n")
    fingerprint = hashlib.sha256("".join(sorted(records)).encode("utf-8")).hexdigest()
    require(len(records) == 2931 and fingerprint == INVENTORY, "Mismatch with Windows reference")
    print(f"6 cabinets, {len(records)} installed files, {len(entries)} verified outputs, {fingerprint}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("installer", type=Path)
    parser.add_argument("destination", type=Path)
    options = parser.parse_args()
    verify(options.binary.resolve(strict=True), options.installer.resolve(strict=True),
           options.destination.resolve())
