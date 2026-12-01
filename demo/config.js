// Networks the demo page can read. Pick one with ?network=<key> in the URL.
//
// The page only reads: it never asks for a wallet and never sends a
// transaction. A network shows up as "not deployed yet" until its deployment
// file exists (scripts/deploy.js or scripts/simulate.js writes it).
//
// To turn on a testnet later: deploy, make sure deployments/<key>.json has
// "deployBlock", and set ready: true below. Nothing else on the page changes.
window.NVP_NETWORKS = {
  localhost: {
    label: "Local test chain",
    short: "Local",
    rpc: "http://127.0.0.1:8545",
    chainId: 31337,
    explorer: null,
    deployment: "/deployments/localhost.json",
    simulationLog: "/demo/out/latest.json",
    logChunk: 0, // 0 = read all events in one request
    ready: true,
  },
  arbitrumSepolia: {
    label: "Arbitrum Sepolia (public testnet)",
    short: "Arbitrum Sepolia",
    rpc: "https://sepolia-rollup.arbitrum.io/rpc",
    chainId: 421614,
    explorer: "https://sepolia.arbiscan.io",
    deployment: "/deployments/arbitrumSepolia.json",
    simulationLog: "/demo/out/latest-arbitrumSepolia.json",
    logChunk: 9000, // public RPCs cap how many blocks one log query can span
    ready: false,
  },
  opSepolia: {
    label: "OP Sepolia (public testnet)",
    short: "OP Sepolia",
    rpc: "https://sepolia.optimism.io",
    chainId: 11155420,
    explorer: "https://sepolia-optimism.etherscan.io",
    deployment: "/deployments/opSepolia.json",
    simulationLog: "/demo/out/latest-opSepolia.json",
    logChunk: 9000,
    ready: false,
  },
};
