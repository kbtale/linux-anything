const fs = require("fs");
const path = require("path");
const vm = require("vm");

const asarPath = path.join(__dirname, "dist", "app.asar");
const buf = fs.readFileSync(asarPath);
const headerPickleSize = buf.readUInt32LE(4);
const jsonLen = buf.readUInt32LE(12);
const index = JSON.parse(buf.subarray(16, 16 + jsonLen).toString("utf8"));
const base = 8 + headerPickleSize;

function readEntry(rel) {
  let node = index;
  for (const part of rel.split("/")) {
    node = node.files[part];
  }
  const start = base + Number(node.offset);
  return buf.subarray(start, start + Number(node.size)).toString("utf8");
}

const pkg = JSON.parse(readEntry("package.json"));
const code = readEntry(pkg.main);
const templateText = readEntry("assets/template.txt");
const mod = { exports: {} };
const fn = vm.runInNewContext("(function(require,module,exports,process){" + code + "\n})", {
  require,
  module: mod,
  exports: mod.exports,
  process,
});
fn(require, mod, mod.exports, process);
mod.exports(process.argv.slice(2), templateText);
