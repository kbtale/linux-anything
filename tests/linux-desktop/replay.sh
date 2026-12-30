set -eu
app="$1"
bundle="$2"
project="$(mktemp -d)"
cp -R examples/desktop/. "$project"
cd "$project"
"$app" scenario check
"$app" import "$bundle"
"$app" plan
"$app" replay --baseline win-desktop --build linux --id linux-pass
result=0
"$app" gate || result="$?"
test "$result" = 3
"$app" status
"$app" status --json | python3 -c 'import sys,json; assert json.load(sys.stdin)["verified"] == 0'
for faulty in linux-truncated linux-unsaved; do
    result=0
    "$app" replay --baseline win-desktop --build "$faulty" --id "$faulty" || result="$?"
    test "$result" = 1
done
