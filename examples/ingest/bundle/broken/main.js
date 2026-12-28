const fs = require("fs");
const path = require("path");

const args = process.argv.slice(2);
const store = process.env.LA_PREFERENCE;
const templatePath = process.env.LA_TEMPLATE || path.join(__dirname, "template.txt");
const templateText = fs.readFileSync(templatePath, "utf8").trim();

if (args.length === 2 && args[0] === "set") {
  process.exit(0);
}
if (args.length === 1 && args[0] === "get") {
  if (!fs.existsSync(store)) {
    process.stderr.write("unset");
    process.exit(4);
  }
  const val = fs.readFileSync(store, "utf8");
  process.stdout.write(templateText + ":" + val);
  process.exit(0);
}
process.exit(2);
