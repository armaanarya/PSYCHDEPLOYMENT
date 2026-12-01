// Fetch the Semaphore v4 proving files (wasm + zkey) for one tree depth from
// npm, since the usual CDN can be blocked. Usage: node scripts/fetch-zk-artifacts.js [depth]
const { execSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const depth = Number(process.argv[2] || 16);
const outDir = path.join(__dirname, "..", "zk-artifacts");
fs.mkdirSync(outDir, { recursive: true });
const want = [`semaphore-${depth}.wasm`, `semaphore-${depth}.zkey`];
if (want.every((f) => fs.existsSync(path.join(outDir, f)))) {
  console.log(`zk artifacts for depth ${depth} already present`);
  process.exit(0);
}
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "zkart-"));
execSync("npm pack @zk-kit/semaphore-artifacts@4.13.0 --silent", { cwd: tmp, stdio: "inherit" });
const tgz = fs.readdirSync(tmp).find((f) => f.endsWith(".tgz"));
execSync(`tar xzf ${tgz} ${want.map((f) => "package/" + f).join(" ")}`, { cwd: tmp });
for (const f of want) fs.copyFileSync(path.join(tmp, "package", f), path.join(outDir, f));
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`wrote ${want.join(", ")} to ${outDir}`);
