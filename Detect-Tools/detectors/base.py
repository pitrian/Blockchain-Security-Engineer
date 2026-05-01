"""
BaseDetector class for SecureScan custom detectors

Provides common utilities and helper methods to build detectors
on top of Slither's AbstractDetector.
"""

from typing import List, Optional, Any
from slither.detectors.abstract_detector import AbstractDetector, DetectorClassification
from slither.core.cfg.node import Node
from slither.core.declarations import Function, Contract
from slither.core.slither_core import SlitherCore


class BaseDetector(AbstractDetector):
    """
    Custom base detector class kế thừa từ Slither's AbstractDetector.

    Cung cấp các helper methods để format output cho rich/CLI/Reporters.
    """

    # Prefix để tránh xung đột với detectors mặc định của Slither
    PREFIX = "custom-"

    def __init__(
        self,
        compilation_unit: SlitherCore,
        slither: "Slither",
        logger: Any,
    ) -> None:
        super().__init__(compilation_unit, slither, logger)
        self.results: List[Any] = []

    def _create_finding(
        self,
        info: List[Any],
        nodes: Optional[List[Node]] = None,
        function: Optional[Function] = None,
        contract: Optional[Contract] = None,
    ) -> Any:
        """
        Tạo một finding với đầy đủ thông tin.

        Args:
            info: Danh sách các thông tin (text, objects)
            nodes: Danh sách các node liên quan
            function: Function chứa lỗi
            contract: Contract chứa lỗi

        Returns:
            Finding object đã được format
        """
        result = self.generate_result(info)

        if function:
            self.add_function_to_json(function, result)

        if contract:
            self.add_contract_to_json(contract, result)

        if nodes:
            for node in nodes:
                self.add_node_to_json(node, result, {"underlying_type": "node"})

        return result

    def add_finding_to_results(
        self,
        info: List[Any],
        nodes: Optional[List[Node]] = None,
        function: Optional[Function] = None,
        contract: Optional[Contract] = None,
    ) -> None:
        """
        Helper method để thêm finding vào results list.

        Args:
            info: Thông tin về lỗi
            nodes: Các node liên quan
            function: Function chứa lỗi
            contract: Contract chứa lỗi
        """
        finding = self._create_finding(info, nodes, function, contract)
        self.results.append(finding)

    def _get_function_name(self, function: Function) -> str:
        """Lấy tên function với đầy đủ thông tin"""
        return function.full_name

    def _get_source_location(self, node: Node) -> str:
        """Lấy source location của một node"""
        return node.source_mapping_str

    def _filter_modifier(
        self,
        function: Function,
        modifier_names: List[str],
    ) -> bool:
        """
        Kiểm tra xem function có sử dụng modifier nào trong danh sách không.

        Args:
            function: Function cần kiểm tra
            modifier_names: Danh sách tên modifier cần tìm

        Returns:
            True nếu tìm thấy modifier
        """
        for modifier in function.modifiers:
            for name in modifier_names:
                if name.lower() in modifier.name.lower():
                    return True
        return False

    def _has_nonreentrant_modifier(self, function: Function) -> bool:
        """
        Kiểm tra xem function có modifier chống reentrancy không.

        Args:
            function: Function cần kiểm tra

        Returns:
            True nếu có modifier chống reentrancy
        """
        return self._filter_modifier(
            function,
            ["nonreentrant", "reentrancyguard", "reentrancy", "mutex"],
        )