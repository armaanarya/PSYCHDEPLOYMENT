// Deploy the five testnet contracts (plus Semaphore's verifier) and wire them.
//   local:    npx hardhat run scripts/deploy.js
//   testnet:  DEPLOYER_KEY=0x... npx hardhat run scripts/deploy.js --network arbitrumSepolia
// The deployer becomes the simulated state election office (ELECTION_ADMIN_ROLE).
const fs = require("fs");
const path = require("path");
const { ethers, network } = require("hardhat");

async function main() {
  const [deployer] = await ethers.getSigners();
  console.log(`network ${network.name}, deployer ${deployer.address}`);
  if (network.name !== "hardhat" && network.name !== "localhost") {
    const balance = await ethers.provider.getBalance(deployer.address);
    console.log(`balance ${ethers.formatEther(balance)} ETH`);
    if (balance < ethers.parseEther("0.002")) {
      console.log("Not enough test ETH to deploy (about 0.001 ETH needed, 0.002 to be safe).");
      console.log(`Send ${network.name} test ETH from a faucet to ${deployer.address}, then run this again.`);
      process.exitCode = 1;
      return;
    }
  }

  const deploy = async (name, args = []) => {
    const c = await ethers.deployContract(name, args);
    await c.waitForDeployment();
    console.log(`  ${name.padEnd(18)} ${await c.getAddress()}`);
    return c;
  };

  // Pages read events from this block on, so they never scan the whole chain.
  const deployBlock = await ethers.provider.getBlockNumber();
  const registry = await deploy("ElectionRegistry", [deployer.address]);
  const verifier = await deploy("SemaphoreVerifier");
  const roots = await deploy("VoterListRoot", [await registry.getAddress()]);
  const board = await deploy("BallotBoard", [await registry.getAddress(), await roots.getAddress(), await verifier.getAddress()]);
  const tally = await deploy("TallyVerifier", [await registry.getAddress(), await board.getAddress()]);
  const seed = await deploy("AuditSeed", [await registry.getAddress(), await board.getAddress()]);
  await (await registry.setModules(roots, board, tally, seed)).wait();
  console.log("  modules wired");

  const out = {
    network: network.name,
    chainId: Number((await ethers.provider.getNetwork()).chainId),
    deployer: deployer.address,
    deployedAt: new Date().toISOString(),
    deployBlock,
    contracts: {
      ElectionRegistry: await registry.getAddress(),
      SemaphoreVerifier: await verifier.getAddress(),
      VoterListRoot: await roots.getAddress(),
      BallotBoard: await board.getAddress(),
      TallyVerifier: await tally.getAddress(),
      AuditSeed: await seed.getAddress(),
    },
  };
  const dir = path.join(__dirname, "..", "deployments");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${network.name}.json`), JSON.stringify(out, null, 2));
  console.log(`wrote deployments/${network.name}.json`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
