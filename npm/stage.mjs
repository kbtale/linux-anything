import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const TARGET_MAP = {
  "x86_64-unknown-linux-gnu": { dir: "linux-x64-gnu", bin: "linux-anything", exe: false },
  "aarch64-unknown-linux-gnu": { dir: "linux-arm64-gnu", bin: "linux-anything", exe: false },
  "x86_64-pc-windows-msvc": { dir: "win32-x64-msvc", bin: "linux-anything.exe", exe: true }
};

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--target") {
      out.target = argv[++i];
    } else if (arg === "--binary") {
      out.binary = argv[++i];
    } else if (arg === "--version") {
      out.version = argv[++i];
    } else if (arg === "--sync-only") {
      out.syncOnly = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return out;
}

function readCargoVersion() {
  const toml = fs.readFileSync(path.join(repoRoot, "Cargo.toml"), "utf8");
  const match = toml.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) {
    throw new Error("Could not read version from Cargo.toml");
  }
  return match[1];
}

function updateJsonVersion(pkgPath, version, isRoot) {
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  pkg.version = version;
  if (isRoot && pkg.optionalDependencies) {
    for (const key of Object.keys(pkg.optionalDependencies)) {
      pkg.optionalDependencies[key] = version;
    }
  }
  fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);
}

function copyIfPresent(src, dst) {
  if (!fs.existsSync(src)) {
    throw new Error(`Required file missing: ${src}`);
  }
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}

const args = parseArgs(process.argv.slice(2));
const version = args.version || readCargoVersion();

updateJsonVersion(path.join(__dirname, "linux-anything", "package.json"), version, true);
for (const meta of Object.values(TARGET_MAP)) {
  updateJsonVersion(path.join(__dirname, meta.dir, "package.json"), version, false);
}

copyIfPresent(path.join(repoRoot, "LICENSE"), path.join(__dirname, "linux-anything", "LICENSE"));
copyIfPresent(
  path.join(repoRoot, "LICENSE-OUTPUT"),
  path.join(__dirname, "linux-anything", "LICENSE-OUTPUT")
);
copyIfPresent(
  path.join(repoRoot, "README.md"),
  path.join(__dirname, "linux-anything", "README.md")
);

if (!args.syncOnly) {
  if (!args.target || !args.binary) {
    throw new Error("Pass --target <triple> --binary <path> (or --sync-only)");
  }
  const meta = TARGET_MAP[args.target];
  if (!meta) {
    throw new Error(`Unsupported target: ${args.target}`);
  }
  const pkgDir = path.join(__dirname, meta.dir);
  const binDst = path.join(pkgDir, "bin", meta.bin);
  copyIfPresent(path.resolve(args.binary), binDst);
  if (!meta.exe) {
    fs.chmodSync(binDst, 0o755);
  }
  copyIfPresent(path.join(repoRoot, "LICENSE"), path.join(pkgDir, "LICENSE"));
  copyIfPresent(path.join(repoRoot, "LICENSE-OUTPUT"), path.join(pkgDir, "LICENSE-OUTPUT"));
  console.log(`Staged ${meta.dir} v${version} -> ${binDst}`);
} else {
  console.log(`Synced npm package manifests to v${version}`);
}
