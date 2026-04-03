const hre = require("hardhat");
const fs = require("fs");

async function main() {
  console.log("Deploying LearningDeFiToken to Sepolia...");

  const [deployer] = await hre.ethers.getSigners();
  console.log("Deploying account:", deployer.address);

  const Token = await hre.ethers.getContractFactory("LearningDeFiToken");
  const token = await Token.deploy();
  await token.waitForDeployment();

  const tokenAddress = await token.getAddress();
  console.log("Token deployed to:", tokenAddress);

  const info = {
    tokenAddress,
    deployer: deployer.address,
    network: hre.network.name,
  };

  fs.writeFileSync("deployment-info.json", JSON.stringify(info, null, 2));
  console.log("Deployment info saved");

  console.log("\n=== Token Details ===");
  console.log("Name:", await token.name());
  console.log("Symbol:", await token.symbol());
  console.log("Total Supply:", (await token.totalSupply()).toString());
  console.log("Reward Rate:", (await token.getRewardRate()).toString(), "%");
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
