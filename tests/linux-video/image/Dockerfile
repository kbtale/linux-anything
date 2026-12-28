FROM linux-anything-audio:0.7
USER root
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg xvfb x11-utils && rm -rf /var/lib/apt/lists/*
USER tester
WORKDIR /work
