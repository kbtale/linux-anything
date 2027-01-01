FROM linux-anything-discovery:local
USER root
RUN apt-get update && apt-get install -y --no-install-recommends g++ locales libwayland-dev weston libvulkan-dev mesa-vulkan-drivers libfreetype-dev fonts-dejavu-core libpipewire-0.3-dev pkg-config && localedef -i de_DE -f UTF-8 de_DE.UTF-8 && rm -rf /var/lib/apt/lists/*
USER tester
WORKDIR /work
