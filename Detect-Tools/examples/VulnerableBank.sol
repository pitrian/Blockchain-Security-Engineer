// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

// Vulnerable contract - Reentrancy
contract VulnerableBank {
    mapping(address => uint256) public balances;

    event Withdrawn(address indexed user, uint256 amount);

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // VULNERABLE: External call before state update
    function withdraw() external {
        uint256 balance = balances[msg.sender];
        require(balance > 0, "No balance");

        // External call BEFORE state update - REENTRANCY!
        (bool success, ) = msg.sender.call{value: balance}("");
        require(success, "Transfer failed");

        // State update happens AFTER external call
        balances[msg.sender] = 0;

        emit Withdrawn(msg.sender, balance);
    }

    function getBalance() external view returns (uint256) {
        return address(this).balance;
    }
}

// Another vulnerable contract - uses tx.origin
contract AuthContract {
    address public owner;

    constructor() {
        owner = tx.origin; // VULNERABLE: Using tx.origin
    }

    function privilegedAction() public {
        // VULNERABLE: tx.origin can be manipulated
        require(tx.origin == owner, "Not owner");
        // Do something privileged
    }

    function transferOwnership(address newOwner) public {
        require(tx.origin == owner, "Not owner");
        owner = newOwner;
    }
}

// Safe contract with nonReentrant modifier
contract SafeBank {
    mapping(address => uint256) public balances;
    mapping(address => bool) public withdrew;

    modifier nonReentrant() {
        require(!withdrew[msg.sender], "No reentrancy");
        _;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // SAFE: Has nonReentrant modifier
    function withdraw() external nonReentrant {
        uint256 balance = balances[msg.sender];
        require(balance > 0);

        balances[msg.sender] = 0;

        (bool success, ) = msg.sender.call{value: balance}("");
        require(success);
    }
}