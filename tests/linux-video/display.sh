set -eu
export DISPLAY=:91
export SDL_AUDIODRIVER=dummy
export XDG_RUNTIME_DIR="$(mktemp -d)"
Xvfb "$DISPLAY" -screen 0 80x48x24 -nolisten tcp >/tmp/display.log 2>&1 &
sleep 1
xdpyinfo >/dev/null
ffplay -loglevel error -nostats -an -noborder -x 80 -y 48 -left 0 -top 0 -f lavfi "testsrc2=size=80x48:rate=25" >/tmp/player.log 2>&1 &
player=$!
sleep 1
kill -0 "$player" || { cat /tmp/player.log; exit 1; }
python3 /harness/window.py /bin/la
