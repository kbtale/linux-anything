set -eu
app="$1"
dir="$(mktemp -d)"
cp -R examples/desktop/. "$dir"
cd "$dir"
cp checks/catalog.toml scenarios/catalog.toml
cp checks/pointer.toml scenarios/pointer.toml
cp checks/clipboard.toml scenarios/clipboard.toml
"$app" record --profile linux --id buttons --case desktop.catalog
"$app" scenario interact --recording buttons --case desktop.catalog --button Open --id desktop.open --out scenarios/open.toml
"$app" record --profile linux --id gestures --case desktop
"$app" replay --baseline gestures --case desktop --build linux-stream --id replay
"$app" inspect replay --case desktop.open --json | python3 -c 'import sys,json; assert json.load(sys.stdin)["steps"][0]["observation"]["desktop"][2]["value"]=="Port this"'
