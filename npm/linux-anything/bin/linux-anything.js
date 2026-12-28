#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");

const TARGETS = {
  "linux:x64": {
    pkg: "@linux-anything/linux-x64-gnu",
    bin: "bin/linux-anything"
  },
  "linux:arm64": {
    pkg: "@linux-anything/linux-arm64-gnu",
    bin: "bin/linux-anything"
  },
  "win32:x64": {
    pkg: "@linux-anything/win32-x64-msvc",
    bin: "bin/linux-anything.exe"
  }
};

const key = `${process.platform}:${process.arch}`;
const target = TARGETS[key];

if (!target) {
  console.error(
    `linux-anything does not publish a prebuilt npm binary for ${process.platform}/${process.arch}.`
  );
  console.error(
    "Install from source with `cargo install linux-anything` or download a release from https://github.com/kbtale/linux-anything/releases."
  );
  process.exit(1);
}

let binaryPath;
try {
  binaryPath = require.resolve(`${target.pkg}/${target.bin}`);
} catch {
  console.error(
    `Could not locate optional platform package ${target.pkg} for ${key}.`
  );
  console.error(
    "Reinstall without --no-optional, install with `cargo install linux-anything`, or download a release from https://github.com/kbtale/linux-anything/releases."
  );
  process.exit(1);
}

const result = spawnSync(binaryPath, process.argv.slice(2), {
  stdio: "inherit"
});

if (result.error) {
  console.error(`Failed to run ${binaryPath}: ${result.error.message}`);
  process.exit(1);
}

if (result.signal) {
  process.kill(process.pid, result.signal);
}

process.exit(result.status === null ? 1 : result.status);
