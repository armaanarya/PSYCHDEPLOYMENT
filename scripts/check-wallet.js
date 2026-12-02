// Shows which wallet Hardhat will deploy from and how much test ETH it holds.
// Never prints the key.
//   npx hardhat run scripts/check-wallet.js --network arbitrumSepolia
const { ethers, network } = require("hardhat");

async function main() {
  const signers = await ethers.getSigners();
  if (!signers.length) {
    console.log("No deploy key set. Run: npx hardhat vars set DEPLOYER_KEY");
    process.exitCode = 1;
    return;
  }
  const address = await signers[0].getAddress();
  const balance = await ethers.provider.getBalance(address);
  const eth = Number(ethers.formatEther(balance));
  console.log(`network  ${network.name}`);
  console.log(`address  ${address}`);
  console.log(`balance  ${eth.toFixed(5)} ETH`);
  // Deploying all six contracts takes roughly 10M gas (see the gas report). Testnet gas
  // is cheap, but leave plenty of room.
  console.log(eth >= 0.002 ? "ready to deploy" : "not enough test ETH yet: about 0.002 ETH is enough. Get some from a faucet for this address");
}

main().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
