set -eu
cd "$(mktemp -d)"
cp /work/examples/audio/mix.py /work/examples/audio/linux-anything.toml .
cp -r /work/examples/audio/scenarios .
la import /windows.labundle
la replay --baseline windows --measure --id portable
la gate --run portable
if la replay --baseline windows --build swap --id swapped
then
    exit 1
else
    test "$?" = 1
fi
