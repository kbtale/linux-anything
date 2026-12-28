set -eu
for project in behavior service; do
    dir="$(mktemp -d)"
    cp -R "/inputs/$project/scenarios" "/inputs/$project/"*.py "/inputs/$project/"*.toml "$dir"
    cd "$dir"
    la import "/inputs/$project.labundle"
    la replay --baseline "$project" --id port
    la report --format junit > /tmp/"$project".xml
    python3 -c 'import sys,xml.etree.ElementTree as ET
suite=ET.parse(sys.argv[1]).getroot()
assert int(suite.attrib["tests"]) > 0
assert suite.attrib["errors"] == suite.attrib["failures"] == "0"' /tmp/"$project".xml
    la gate
    la coverage --json | python3 -c 'import sys,json
c=json.load(sys.stdin)
assert c["verified_cases"] == c["contracted_cases"] == c["exercised_in_last_replay"] > 0
print("Verified",c["verified_cases"],"cases")'
    failed=0
    la replay --baseline "$project" --build broken --id lost || failed="$?"
    test "$failed" = 1
    failed=0
    la report --run lost --json > /tmp/lost.json || failed="$?"
    test "$failed" = 1
    python3 -c 'import json
r=json.load(open("/tmp/lost.json"))
assert r["status"]=="failed"
if r["source"]["id"]=="service":
    assert len(r["cases"])==1
    assert {(d["step"],d["field"]) for d in r["cases"][0]["changes"]}=={
        (2,"http/2/status"),(2,"http/2/body"),(2,"http/5/status"),(2,"http/5/body")}
else:
    assert len(r["cases"])==2
    assert all(any(d["field"]=="preference" for d in c["changes"]) for c in r["cases"])'
done
