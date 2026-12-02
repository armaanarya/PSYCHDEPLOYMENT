require("@nomicfoundation/hardhat-toolbox");
const { subtask, vars } = require("hardhat/config");
const { TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD } = require("hardhat/builtin-tasks/task-names");

const SOLC_VERSION = "0.8.28";

// Compile with the solc-js build from npm instead of downloading a native
// compiler. Some networks (school wifi, sandboxes) block binaries.soliditylang.org.
subtask(TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD, async (args, hre, runSuper) => {
  if (args.solcVersion !== SOLC_VERSION) return runSuper();
  const solc = require("solc");
  return {
    compilerPath: require.resolve("solc/soljson.js"),
    isSolcJs: true,
    version: SOLC_VERSION,
    longVersion: solc.version().replace(".Emscripten.clang", ""),
  };
});

// The deploy key lives in Hardhat's own config store on your computer, outside
// this project, so it never ends up in git or in your shell history.
// Set it once with: npx hardhat vars set DEPLOYER_KEY
const accounts = vars.has("DEPLOYER_KEY") ? [vars.get("DEPLOYER_KEY")] : [];

module.exports = {
  solidity: {
    version: SOLC_VERSION,
    settings: { optimizer: { enabled: true, runs: 200 }, viaIR: true, evmVersion: "cancun" },
  },
  networks: {
    hardhat: { blockGasLimit: 60_000_000 },
    // Public L2 testnets. Both settle to Ethereum Sepolia.
    arbitrumSepolia: {
      url: process.env.ARB_SEPOLIA_RPC || "https://sepolia-rollup.arbitrum.io/rpc",
      chainId: 421614,
      accounts,
    },
    opSepolia: {
      url: process.env.OP_SEPOLIA_RPC || "https://sepolia.optimism.io",
      chainId: 11155420,
      accounts,
    },
  },
  mocha: { timeout: 600_000 },
};
