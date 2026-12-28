set -eu
cd "$(mktemp -d)"
mkdir scenarios
cp /harness/live.toml scenarios/
cp /harness/linux-anything.toml .
printf 'env = { XDG_RUNTIME_DIR = "%s" }\n' "$XDG_RUNTIME_DIR" >> linux-anything.toml
export LA_AUDIO_LIVE=1
la audio-devices
la record --id local
la replay --baseline local --id candidate
la gate --run candidate
python3 /harness/verify.py
