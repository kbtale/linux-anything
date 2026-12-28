set -eu
export XDG_RUNTIME_DIR="$(mktemp -d)"
pipewire >/tmp/pipewire.log 2>&1 &
sleep 1
wireplumber >/tmp/wireplumber.log 2>&1 &
sleep 1
for device in la_first la_second
do
    pw-cli create-node adapter "{ factory.name=support.null-audio-sink node.name=$device node.description=$device media.class=Audio/Sink object.linger=true audio.position=[ FL FR ] }"
done
sleep 1
pw-jack "$@"
