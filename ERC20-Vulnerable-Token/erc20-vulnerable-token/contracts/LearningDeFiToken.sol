// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/**
 * @title LearningDeFiToken
 * @dev ERC20 token with intentional vulnerability for educational purposes
 * 
 * VULNERABILITY: claimReward() has no tracking of claimed rewards
 * Attack: User can repeatedly call claimReward() to mint unlimited tokens
 */
contract LearningDeFiToken is ERC20 {
    uint256 public rewardRate = 10;

    event RewardClaimed(address indexed user, uint256 rewardAmount);

    constructor() ERC20("LearningDeFiToken", "LDT") {
        _mint(msg.sender, 1000000 * 10**decimals());
    }

    /**
     * @dev Claim rewards based on token balance
     * VULNERABLE: No tracking of claimed rewards - can be called unlimited times
     */
    function claimReward() external {
        uint256 balance = balanceOf(msg.sender);
        require(balance > 0, "No tokens to claim rewards");

        uint256 reward = (balance * rewardRate) / 100;
        _mint(msg.sender, reward);

        emit RewardClaimed(msg.sender, reward);
    }

    function getRewardRate() external view returns (uint256) {
        return rewardRate;
    }
}
