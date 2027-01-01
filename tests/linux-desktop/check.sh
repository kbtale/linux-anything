set -eu
image=linux-anything-desktop:local
docker build -t "$image" tests/linux-desktop
binary="$(cargo test --locked --test desktop --no-run --message-format=json |
    python3 -c 'import json,sys
print(next(r["executable"] for r in map(json.loads,sys.stdin) if r.get("executable") and r["target"]["name"]=="desktop"))')"
app="$(dirname "$(dirname "$binary")")/linux-anything"
test -f "$binary"
test -f "$app"
run_session() {
    session="$1"
    shift
    docker run --rm --network none -e LA_TEST_BINARY=/bin/la \
        --mount "type=bind,src=$binary,dst=/bin/desktop-tests,readonly" \
        --mount "type=bind,src=$app,dst=/bin/la,readonly" \
        --mount "type=bind,src=$PWD/examples/desktop,dst=/work/examples/desktop,readonly" \
        --mount "type=bind,src=$PWD/tests/linux-desktop,dst=/work/harness,readonly" \
        --mount "type=bind,src=$PWD/src/behavior/desktop,dst=/driver,readonly" \
        "$image" dbus-run-session -- sh harness/run.sh "$session" "$@"
}
for session in x11 wayland; do
    run_session "$session" /bin/desktop-tests --include-ignored --test-threads=1
    if [ "$#" -gt 0 ]; then
        test -f "$1"
        docker run --rm --network none \
            --mount "type=bind,src=$(realpath "$1"),dst=/windows.labundle,readonly" \
            --mount "type=bind,src=$app,dst=/bin/la,readonly" \
            --mount "type=bind,src=$PWD/examples/desktop,dst=/work/examples/desktop,readonly" \
            --mount "type=bind,src=$PWD/tests/linux-desktop,dst=/work/harness,readonly" \
            "$image" dbus-run-session -- sh harness/run.sh "$session" sh harness/replay.sh /bin/la /windows.labundle
    fi
done
run_session x11 python3 harness/filechooser.py
