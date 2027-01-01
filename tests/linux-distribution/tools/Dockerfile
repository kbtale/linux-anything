FROM linux-anything-distribution:local
USER root
RUN apt-get update && apt-get install -y --no-install-recommends flatpak ostree squashfs-tools libarchive-tools nix-bin pacman-package-manager makepkg fakeroot zstd && rm -rf /var/lib/apt/lists/*
USER tester
WORKDIR /work
