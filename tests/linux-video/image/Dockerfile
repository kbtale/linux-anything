FROM linux-anything-audio:local
USER root
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg xvfb x11-utils && rm -rf /var/lib/apt/lists/*
USER tester
WORKDIR /work
