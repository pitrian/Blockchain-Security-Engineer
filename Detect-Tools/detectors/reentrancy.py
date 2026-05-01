"""
Reentrancy Detector

Phát hiện lỗ hổng Reentrancy - External call trước khi thay đổi state variables.

Reference: https://swcregistry.io/docs/SWC-107
"""

from typing import List, Set, Optional, Tuple

from slither.core.cfg.node import Node, NodeType
from slither.core.declarations import Function, Contract
from slither.detectors.abstract_detector import DetectorClassification
from slither.slithir.operations import (
    Call,
    LowLevelCall,
    HighLevelCall,
    Send,
    Transfer,
)

from detectors.base import BaseDetector


class CustomReentrancy(BaseDetector):
    """
    Detector phát hiện Reentrancy vulnerabilities.

    Logic:
    1. Duyệt qua tất cả functions trong contracts
    2. Tìm các node chứa external call (call, delegatecall, send, transfer)
    3. Kiểm tra xem có state variable được write SAU external call không
    4. Bỏ qua nếu function có modifier nonReentrant
    """

    ARGUMENT = "custom-reentrancy"
    HELP = "Reentrancy vulnerability (SWC-107)"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.MEDIUM

    WIKI = "https://swcregistry.io/docs/SWC-107"
    WIKI_TITLE = "Reentrancy"
    WIKI_DESCRIPTION = """
    A reentrancy vulnerability occurs when a contract makes an external call
    to another contract before updating its internal state. This allows the
    called contract to call back into the original contract and potentially
    manipulate its state unexpectedly.
    """
    WIKI_EXPLOIT_SCENARIO = """
```solidity
pragma solidity ^0.8.0;

contract VulnerableBank {
    mapping(address => uint256) public balances;

    function withdraw() public {
        uint256 balance = balances[msg.sender];
        require(balance > 0);

        // External call BEFORE state update - VULNERABLE!
        (bool success, ) = msg.sender.call{value: balance}("");
        require(success);

        // State update happens AFTER external call
        balances[msg.sender] = 0;
    }
}
```

An attacker can call withdraw() in a malicious contract that implements
a fallback function to call withdraw() again before the balance is reset.
"""
    WIKI_RECOMMENDATION = """
    Follow the Check-Effects-Interactions pattern:
    1. Check: Verify conditions (e.g., balance > 0)
    2. Effects: Update internal state (e.g., balance = 0)
    3. Interactions: Make external calls (e.g., transfer())
    """

    def _detect(self) -> List:
        """
        Phát hiện reentrancy vulnerabilities.

        Returns:
            List các findings
        """
        # Track visited nodes to avoid duplicates
        visited: Set[int] = set()

        # Iterate through all contracts
        for contract in self.contracts:
            for function in contract.functions_declared:
                # Skip if not implemented
                if not function.is_implemented:
                    continue

                # Skip constructors
                if function.is_constructor:
                    continue

                # Skip functions with nonReentrant modifier
                if self._has_nonreentrant_modifier(function):
                    continue

                # Find reentrancy patterns in this function
                self._check_function_for_reentrancy(function, visited)

        return self.results

    def _check_function_for_reentrancy(self, function: Function, visited: Set[int]) -> None:
        """
        Kiểm tra một function có chứa reentrancy vulnerability không.

        Args:
            function: Function cần kiểm tra
            visited: Set các node đã visited
        """
        # Get all external calls and state writes
        external_calls = self._find_external_calls(function)
        state_writes = self._find_state_writes(function)

        # For each external call, check if there's a state write after it
        for call_node in external_calls:
            # Get nodes after this call in the CFG
            nodes_after_call = self._get_nodes_after(function, call_node)

            # Check if any of these nodes write to state variables
            for node_after in nodes_after_call:
                if node_after in state_writes:
                    # Found potential reentrancy!
                    self._report_reentrancy(function, call_node, node_after, visited)
                    break

    def _find_external_calls(self, function: Function) -> List[Node]:
        """
        Tìm tất cả các node chứa external calls.

        Args:
            function: Function cần kiểm tra

        Returns:
            List các node chứa external calls
        """
        external_calls = []

        for node in function.nodes:
            for ir in node.irs:
                if self._is_external_call_ir(ir):
                    external_calls.append(node)
                    break

        return external_calls

    def _find_state_writes(self, function: Function) -> Set[Node]:
        """
        Tìm tất cả các node ghi state variables.

        Args:
            function: Function cần kiểm tra

        Returns:
            Set các node ghi state variables
        """
        state_writes = set()

        for node in function.nodes:
            # Check if node writes to state variables
            if node.state_variables_written:
                state_writes.add(node)

        return state_writes

    def _get_nodes_after(self, function: Function, start_node: Node) -> List[Node]:
        """
        Lấy tất cả các node sau một node trong CFG (theo thứ tự execution).

        Args:
            function: Function chứa nodes
            start_node: Node bắt đầu

        Returns:
            List các node sau start_node
        """
        # Get node positions (line numbers)
        all_nodes = list(function.nodes)
        start_idx = -1

        for i, node in enumerate(all_nodes):
            if node == start_node:
                start_idx = i
                break

        if start_idx == -1:
            return []

        # Return all nodes after this one
        return all_nodes[start_idx + 1:]

    def _is_external_call_ir(self, ir) -> bool:
        """
        Kiểm tra xem IR operation có phải là external call không.

        Args:
            ir: IR operation

        Returns:
            True nếu là external call
        """
        if isinstance(ir, (LowLevelCall, Send, Transfer)):
            return True

        if isinstance(ir, HighLevelCall):
            # HighLevelCall includes: token.transfer(), address.call(), etc.
            # Check if it sends ether or can callback
            return ir.can_send_eth() or ir.can_reenter()

        return False

    def _report_reentrancy(
        self,
        function: Function,
        call_node: Node,
        state_write_node: Node,
        visited: Set[int],
    ) -> None:
        """
        Báo cáo một reentrancy vulnerability.

        Args:
            function: Function chứa lỗi
            call_node: Node chứa external call
            state_write_node: Node ghi state sau external call
            visited: Set tránh duplicate
        """
        # Use node_id to avoid duplicates
        call_node_id = call_node.node_id
        if call_node_id in visited:
            return
        visited.add(call_node_id)

        # Get contract
        contract = function.contract

        # Get code snippet for the call node
        call_code = ""
        if call_node.source_mapping:
            call_code = call_node.source_mapping.content or ""

        # Build info
        info = [
            f"Reentrancy vulnerability in function {function.name}.\n",
            f"External call at line {call_node.lineno} happens BEFORE state update.\n",
        ]

        if call_code:
            info.append(f"Call code: {call_code.strip()}\n")

        info.append(f"State variable updated after external call.\n")

        # Add finding
        self.add_finding_to_results(
            info=info,
            nodes=[call_node, state_write_node],
            function=function,
            contract=contract,
        )

    def _get_called_contract(self, call_node: Node) -> Optional[Contract]:
        """
        Lấy contract được gọi từ external call.

        Args:
            call_node: Node chứa external call

        Returns:
            Contract được gọi hoặc None
        """
        for ir in call_node.irs:
            if isinstance(ir, HighLevelCall):
                return ir.destination
            elif isinstance(ir, LowLevelCall):
                if hasattr(ir, "destination"):
                    return ir.destination

        return None