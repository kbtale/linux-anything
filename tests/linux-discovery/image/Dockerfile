FROM linux-anything-distribution:local
USER root
RUN apt-get update && apt-get install -y --no-install-recommends strace dbus-bin && rm -rf /var/lib/apt/lists/*
USER tester
WORKDIR /work
