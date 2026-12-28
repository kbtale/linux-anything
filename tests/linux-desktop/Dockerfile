FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    at-spi2-core dbus-x11 fonts-dejavu-core gir1.2-atspi-2.0 gir1.2-gtk-3.0 \
    python3-gi python3-xlib python3-pil xauth xvfb openbox \
    sway wtype grim xdg-desktop-portal xdg-desktop-portal-gtk \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home tester
USER tester
ENV LANG=C.UTF-8
WORKDIR /work
