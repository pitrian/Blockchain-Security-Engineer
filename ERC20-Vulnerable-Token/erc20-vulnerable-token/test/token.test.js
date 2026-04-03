const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("LearningDeFiToken", function () {
  let token;
  let owner;
  let user1;

  beforeEach(async function () {
    [owner, user1] = await ethers.getSigners();
    const Token = await ethers.getContractFactory("LearningDeFiToken");
    token = await Token.deploy();
    await token.waitForDeployment();
  });

  describe("Basic ERC20", function () {
    it("should have correct token details", async function () {
      expect(await token.name()).to.equal("LearningDeFiToken");
      expect(await token.symbol()).to.equal("LDT");
      expect(await token.decimals()).to.equal(18);
    });

    it("should mint initial supply to deployer", async function () {
      const expectedSupply = ethers.parseEther("1000000");
      expect(await token.totalSupply()).to.equal(expectedSupply);
    });

    it("should allow transfers", async function () {
      await token.transfer(user1.address, ethers.parseEther("100"));
      expect(await token.balanceOf(user1.address)).to.equal(ethers.parseEther("100"));
    });

    it("should allow approve and transferFrom", async function () {
      await token.approve(user1.address, ethers.parseEther("50"));
      expect(await token.allowance(owner.address, user1.address)).to.equal(ethers.parseEther("50"));
    });
  });

  describe("Reward Claim", function () {
    it("should allow users to claim rewards", async function () {
      await token.transfer(user1.address, ethers.parseEther("100"));
      const initialBalance = await token.balanceOf(user1.address);
      const expectedReward = (initialBalance * 10n) / 100n;

      await token.connect(user1).claimReward();
      expect(await token.balanceOf(user1.address)).to.equal(initialBalance + expectedReward);
    });

    it("should fail when user has no tokens", async function () {
      await expect(token.connect(user1).claimReward()).to.be.revertedWith("No tokens to claim rewards");
    });
  });

  describe("Vulnerability Demo", function () {
    it("demonstrates unlimited minting", async function () {
      await token.transfer(user1.address, ethers.parseEther("100"));
      const initialSupply = await token.totalSupply();

      for (let i = 0; i < 5; i++) {
        await token.connect(user1).claimReward();
      }

      const finalSupply = await token.totalSupply();
      console.log("\nSupply increased from", initialSupply.toString(), "to", finalSupply.toString());
      expect(finalSupply).to.be.gt(initialSupply * 2n);
    });
  });
});
