# ERC20 Token with Intentional Vulnerability

An educational DeFi smart contract project demonstrating a common reward logic vulnerability that allows attackers to mint unlimited tokens.

This project is designed to help developers and security researchers understand how logic flaws in reward mechanisms can lead to serious economic exploits.

---

# Project Goal

The goal of this project is to:

• Implement a basic ERC20 token  
• Add a DeFi-style reward mechanism  
• Introduce a **deliberate vulnerability**  
• Demonstrate how attackers exploit the flaw  
• Provide a mitigation strategy

---

# Technology Stack

Solidity — Smart contract language  
Hardhat — Ethereum development framework  
Mocha / Chai — Testing framework  
Node.js — Runtime environment

Blockchain target: Ethereum

---

# Token Specification

| Property | Value |
|--------|------|
| Name | LearningDeFiToken |
| Symbol | LDT |
| Decimals | 18 |
| Initial Supply | 1,000,000 |

---

# Smart Contract Features

### Standard ERC20 functionality

The token supports:

- transfer()
- approve()
- transferFrom()

### Reward System

Users can call:


claimReward()


to receive additional tokens based on their current balance.

Example:


Reward = balance × rewardRate


---

# Vulnerability Explanation

The `claimReward()` function **does not track whether a user has already claimed rewards**.

This allows users to repeatedly call the function to continuously mint new tokens.

Because rewards are calculated using the **current balance**, each claim increases the balance, which increases the next reward.

This creates a **compounding mint exploit**.

---

# Attack Scenario

1. Attacker acquires a small number of tokens
2. Attacker calls `claimReward()`
3. Reward tokens are minted
4. Balance increases
5. Attacker calls `claimReward()` again
6. Reward grows larger each time

Result:

Unlimited token minting.

---

# Example Exploit Result


Initial Supply: 1,000,000 LDT
After exploit: Supply increases due to repeated reward claims


---

# Project Structure


erc20-vulnerable-token/
│
├── contracts/
│ ├── LearningDeFiToken.sol # Vulnerable ERC20 token
│ └── Exploit.sol # Attack contract
│
├── scripts/
│ ├── deploy.js # Deploy token
│ └── exploit.js # Demonstrate attack
│
├── test/
│ └── token.test.js # Automated vulnerability tests
│
├── hardhat.config.js
└── package.json


---

# Installation

Install dependencies


npm install


Compile contracts


npx hardhat compile


Run tests


npx hardhat test


---

# Deploy to Testnet

Create a `.env` file:


SEPOLIA_RPC_URL=your_rpc_url
PRIVATE_KEY=your_private_key


Deploy contract:


npx hardhat run scripts/deploy.js --network sepolia


---

# Exploit Demonstration

Run the exploit script:


npx hardhat run scripts/exploit.js


The script repeatedly calls `claimReward()` to demonstrate supply inflation.

---

# Mitigation Strategy

A secure implementation should track reward claims.

Example fix:

```solidity
mapping(address => bool) public hasClaimed;

function claimReward() external {
    require(!hasClaimed[msg.sender], "Already claimed");
    hasClaimed[msg.sender] = true;
}

Alternative solutions:

• reward cooldown
• snapshot balances
• capped reward distribution

Learning Objectives

This project teaches:

• ERC20 token mechanics
• DeFi reward design
• Smart contract vulnerability analysis
• Exploit development
• Security mitigation strategies


=========================================
```markdown
# ERC20 Token có lỗ hổng bảo mật (Educational)

Đây là project học về **bảo mật Smart Contract trong DeFi**.

Project mô phỏng một token ERC20 có cơ chế reward nhưng chứa **lỗ hổng logic**, cho phép attacker mint token vô hạn.

---

# Mục tiêu của project

Project được xây dựng để:

• Tạo một ERC20 token cơ bản  
• Thêm cơ chế reward giống DeFi protocol  
• Cố tình tạo lỗ hổng bảo mật  
• Demonstrate cách attacker exploit  
• Đưa ra phương án fix

---

# Công nghệ sử dụng

Solidity — viết smart contract  
Hardhat — framework phát triển Ethereum  
Mocha / Chai — framework testing  
Node.js — runtime environment

Blockchain mục tiêu: Ethereum

---

# Thông số token

| Thuộc tính | Giá trị |
|------------|--------|
| Name | LearningDeFiToken |
| Symbol | LDT |
| Decimals | 18 |
| Initial Supply | 1,000,000 |

---

# Chức năng của smart contract

Token hỗ trợ các function chuẩn ERC20:

- transfer()
- approve()
- transferFrom()

---

# Cơ chế Reward

User có thể gọi:


claimReward()


để nhận thêm token.

Reward được tính theo công thức:


Reward = balance × rewardRate


---

# Lỗ hổng bảo mật

Function `claimReward()` **không lưu trạng thái đã claim reward hay chưa**.

Điều này cho phép user gọi function này nhiều lần liên tục.

Vì reward tính theo balance hiện tại nên mỗi lần claim:

- balance tăng
- reward lần sau lớn hơn

Dẫn tới việc **mint token vô hạn**.

---

# Kịch bản tấn công

1. Attacker có một lượng token nhỏ
2. Gọi `claimReward()`
3. Nhận reward token
4. Balance tăng
5. Tiếp tục gọi `claimReward()`

Lặp lại nhiều lần → token supply tăng liên tục.

---

# Cấu trúc project


erc20-vulnerable-token/

contracts/
LearningDeFiToken.sol # contract token có lỗ hổng
Exploit.sol # contract exploit

scripts/
deploy.js # deploy contract
exploit.js # chạy exploit demo

test/
token.test.js # test và chứng minh vulnerability

hardhat.config.js
package.json


---

# Cài đặt

Cài dependency


npm install


Compile contract


npx hardhat compile


Run test


npx hardhat test


---

# Deploy lên testnet

Tạo file `.env`


SEPOLIA_RPC_URL=your_rpc_url
PRIVATE_KEY=your_private_key


Deploy:


npx hardhat run scripts/deploy.js --network sepolia


---

# Chạy exploit demo


npx hardhat run scripts/exploit.js


Script sẽ gọi `claimReward()` nhiều lần để chứng minh exploit.

---

# Cách fix lỗ hổng

Cần track trạng thái reward đã claim:

```solidity
mapping(address => bool) public hasClaimed;

hoặc:

cooldown reward
snapshot balance
giới hạn reward
Mục tiêu học tập

Project này giúp hiểu:

• cơ chế ERC20 token
• logic reward trong DeFi
• cách phân tích vulnerability
• cách viết exploit
• cách fix bug trong smart contract