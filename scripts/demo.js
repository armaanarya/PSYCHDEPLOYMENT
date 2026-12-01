// One command: start a local chain, run the simulated election, serve the page.
//   npm run demo            honest run
//   npm run demo:drop       an office drops a ballot
//   npm run demo:stuff      an office stuffs ballots
// Ctrl-C stops everything.
const { spawn, spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const { serve } = require("./serve-demo");

const ROOT = path.join(__dirname, "..");
const RPC = "http://127.0.0.1:8545";

async function rpcUp() {
  try {
    const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }) });
    return r.ok;
  } catch {
    return false;
  }
}

async function main() {
  fs.mkdirSync(path.join(ROOT, "demo", "out"), { recursive: true });
  let node;
  if (await rpcUp()) {
    console.log("using the chain already running at " + RPC);
  } else {
    console.log("starting local chain (log: demo/out/node.log)");
    const out = fs.openSync(path.join(ROOT, "demo", "out", "node.log"), "w");
    node = spawn("npx", ["hardhat", "node"], { cwd: ROOT, stdio: ["ignore", out, out] });
    for (let i = 0; i < 120 && !(await rpcUp()); i++) await new Promise((r) => setTimeout(r, 500));
    if (!(await rpcUp())) throw new Error("local chain did not start; see demo/out/node.log");
  }

  const sim = spawnSync("npx", ["hardhat", "run", "scripts/simulate.js", "--network", "localhost"], {
    cwd: ROOT,
    stdio: "inherit",
    env: { ...process.env, ATTACK: process.env.ATTACK || "none" },
  });
  if (sim.status !== 0) {
    if (node) node.kill();
    process.exit(sim.status || 1);
  }

  const server = await serve();
  console.log(`\nopen http://127.0.0.1:${server.address().port}/   (Ctrl-C to stop)`);
  const stop = () => {
    server.close();
    if (node) node.kill();
    process.exit(0);
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
