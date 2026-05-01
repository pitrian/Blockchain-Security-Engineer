"""
TxOrigin Detector

Phát hiện việc sử dụng tx.origin thay vì msg.sender cho authentication.
Đây là một lỗ hổng bảo mật vì tx.origin có thể bị manipulated trong
một số trường hợp (ví dụ: proxy contracts).

Reference: https://swcregistry.io/docs/SWC-115
"""

from typing import List

from slither.core.expressions import Identifier
from slither.detectors.abstract_detector import AbstractDetector, DetectorClassification
from slither.slithir.operations import Operation, Binary, BinaryType

from detectors.base import BaseDetector


class TxOrigin(BaseDetector):
    """
    Detector phát hiện việc sử dụng tx.origin trong authorization logic.
    """

    ARGUMENT = "custom-tx-origin"
    HELP = "Authorization through tx.origin (SWC-115)"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.HIGH

    WIKI = "https://swcregistry.io/docs/SWC-115"
    WIKI_TITLE = "Authorization through tx.origin"
    WIKI_DESCRIPTION = """
    Authorization should not be done through tx.origin because a malicious
    contract can call the victim contract in the same transaction and bypass
    the authorization check.
    """
    WIKI_EXPLOIT_SCENARIO = """
```solidity
pragma solidity ^0.8.0;

contract Auth {
    address owner;

    constructor() {
        owner = tx.origin;
    }

    function privilegedAction() public {
        require(tx.origin == owner);
        // Only owner can call this
    }
}
```

An attacker can deploy a malicious contract that calls Auth.privilegedAction().
Since tx.origin will be the attacker's address (not the contract's), the check passes.
"""
    WIKI_RECOMMENDATION = "Use msg.sender instead of tx.origin for authorization."

    def _detect(self) -> List:
        """
        Phát hiện tx.origin usage trong contract.

        Returns:
            List các findings
        """
        results = []

        # Iterate through all contracts
        for contract in self.contracts:
            # Check all functions
            for function in contract.functions_declared:
                # Skip if function is not implemented
                if not function.is_implemented:
                    continue

                # Check all nodes in the function
                tx_origin_found = self._find_tx_origin(function)

                if tx_origin_found:
                    # Create finding
                    info = [
                        f"Function {function.name} uses tx.origin for authorization.\n",
                        "Use msg.sender instead for security.\n",
                    ]

                    # Add finding
                    self.add_finding_to_results(
                        info=info,
                        nodes=tx_origin_found,
                        function=function,
                        contract=contract,
                    )

        return self.results

    def _find_tx_origin(self, function) -> List:
        """
        Tìm các node chứa tx.origin trong function.

        Args:
            function: Function cần kiểm tra

        Returns:
            List các nodes chứa tx.origin
        """
        found_nodes = []

        for node in function.nodes:
            # Check if node contains tx.origin
            # We need to look at:
            # 1. node.irs (SlithIR operations)
            # 2. node.expression (expressions)

            if self._node_contains_tx_origin(node):
                found_nodes.append(node)

        return found_nodes

    def _node_contains_tx_origin(self, node) -> bool:
        """
        Kiểm tra xem node có chứa tx.origin không.

        Args:
            node: Node cần kiểm tra

        Returns:
            True nếu node chứa tx.origin
        """
        # Check SlithIR operations
        for ir in node.irs:
            if self._ir_contains_tx_origin(ir):
                return True

        # Check expressions in the node
        if node.expression:
            if self._expression_contains_tx_origin(node.expression):
                return True

        return False

    def _ir_contains_tx_origin(self, ir: Operation) -> bool:
        """
        Kiểm tra IR operation có chứa tx.origin không.

        Args:
            ir: IR operation

        Returns:
            True nếu IR chứa tx.origin
        """
        # Check if IR is a Binary operation
        if isinstance(ir, Binary):
            left = ir.variable_left
            right = ir.variable_right

            # Check both operands
            if left and self._is_tx_origin(left):
                return True
            if right and self._is_tx_origin(right):
                return True

        return False

    def _expression_contains_tx_origin(self, expression) -> bool:
        """
        Kiểm tra expression có chứa tx.origin không.

        Args:
            expression: Expression cần kiểm tra

        Returns:
            True nếu expression chứa tx.origin
        """
        if isinstance(expression, Identifier):
            if expression.value and hasattr(expression.value, "name"):
                return expression.value.name == "tx.origin"

        # Recursively check child expressions (if they have children attribute)
        if hasattr(expression, 'children'):
            for child in expression.children:
                if self._expression_contains_tx_origin(child):
                    return True

        return False

    def _is_tx_origin(self, var) -> bool:
        """
        Kiểm tra variable có phải là tx.origin không.

        Args:
            var: Variable

        Returns:
            True nếu là tx.origin
        """
        # Check if it's an identifier (variable reference)
        if isinstance(var, Identifier):
            if hasattr(var, "value") and var.value:
                if hasattr(var.value, "name"):
                    return var.value.name == "tx.origin"

        # Check name attribute directly
        if hasattr(var, "name") and var.name == "tx.origin":
            return True

        return False