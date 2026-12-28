set -eu
export XDG_RUNTIME_DIR="$(mktemp -d)"
export XDG_SESSION_TYPE="$1"
export GSETTINGS_BACKEND=memory
export NO_AT_BRIDGE=0
shift
if [ "$XDG_SESSION_TYPE" = x11 ]; then
    Xvfb :91 -screen 0 1280x800x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
    export DISPLAY=:91
    sleep 0.4
    openbox >/tmp/openbox.log 2>&1 &
elif [ "$XDG_SESSION_TYPE" = wayland ]; then
    export WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman
    export LA_WAYLAND_INPUT=wtype LA_WAYLAND_CAPTURE=sway
    printf 'output * mode 1280x800\nxwayland disable\ndefault_border none\n' >"$XDG_RUNTIME_DIR/config"
    sway -c "$XDG_RUNTIME_DIR/config" >/tmp/sway.log 2>&1 &
    sleep 1
    export WAYLAND_DISPLAY="$(basename "$(find "$XDG_RUNTIME_DIR" -name 'wayland-*' -type s | head -1)")"
    export SWAYSOCK="$(find "$XDG_RUNTIME_DIR" -name 'sway-ipc*' -type s | head -1)"
    wtype -s 600000 &
    if [ -z "$SWAYSOCK" ]; then cat /tmp/sway.log; exit 1; fi
else
    exit 2
fi
dbus-update-activation-environment --all
dbus-send --session --print-reply --dest=org.a11y.Bus /org/a11y/bus org.a11y.Bus.GetAddress
sleep 0.4
exec "$@"
