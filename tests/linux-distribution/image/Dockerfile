FROM linux-anything-audio:local
USER root
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev musl-tools rpm dpkg-dev binutils && rm -rf /var/lib/apt/lists/*
USER tester
WORKDIR /work
