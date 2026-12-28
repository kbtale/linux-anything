FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    dbus-daemon pipewire-jack pipewire-bin pipewire wireplumber libspa-0.2-modules \
    python3 sox libsox-fmt-base && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home tester
USER tester
ENV LANG=C.UTF-8
WORKDIR /work
