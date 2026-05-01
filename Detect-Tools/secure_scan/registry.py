"""
Registry for SecureScan Detectors

Auto-discovers và loads tất cả custom detectors từ thư mục detectors/
"""

import importlib
import inspect
import pkgutil
from pathlib import Path
from typing import Dict, List, Type, Optional

# Import BaseDetector để check inheritance
from detectors.base import BaseDetector


class DetectorRegistry:
    """
    Registry class để quản lý và auto-load các detector.
    """

    _instance: Optional["DetectorRegistry"] = None
    _detectors: Dict[str, Type[BaseDetector]] = {}

    def __new__(cls) -> "DetectorRegistry":
        """Singleton pattern để tránh re-load nhiều lần"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._detectors = {}
        return cls._instance

    def register(self, detector_class: Type[BaseDetector]) -> None:
        """
        Đăng ký một detector class.

        Args:
            detector_class: Class kế thừa từ BaseDetector
        """
        if not inspect.isclass(detector_class):
            raise TypeError(f"{detector_class} is not a class")

        if not issubclass(detector_class, BaseDetector):
            raise TypeError(
                f"{detector_class.__name__} must inherit from BaseDetector"
            )

        # Lấy ARGUMENT attribute làm key
        argument = getattr(detector_class, "ARGUMENT", None)
        if not argument:
            raise ValueError(
                f"{detector_class.__name__} must have ARGUMENT attribute"
            )

        self._detectors[argument] = detector_class

    def get(self, argument: str) -> Optional[Type[BaseDetector]]:
        """
        Lấy detector class theo argument name.

        Args:
            argument: Tên detector (ARGUMENT attribute)

        Returns:
            Detector class hoặc None nếu không tìm thấy
        """
        return self._detectors.get(argument)

    def list_all(self) -> List[str]:
        """
        Liệt kê tất cả detector đã đăng ký.

        Returns:
            Danh sách tên các detectors
        """
        return list(self._detectors.keys())

    def get_all_detectors(self) -> Dict[str, Type[BaseDetector]]:
        """
        Lấy tất cả detectors đã đăng ký.

        Returns:
            Dictionary mapping argument -> detector class
        """
        return self._detectors.copy()

    def get_by_category(self, category: str) -> List[Type[BaseDetector]]:
        """
        Lấy detectors theo category (impact level).

        Args:
            category: HIGH, MEDIUM, LOW, INFORMATIONAL

        Returns:
            List các detector classes
        """
        from slither.detectors.abstract_detector import DetectorClassification

        result = []
        for detector_class in self._detectors.values():
            impact = getattr(detector_class, "IMPACT", None)
            if impact == getattr(DetectorClassification, category.upper(), None):
                result.append(detector_class)
        return result


def discover_detectors_from_module(module) -> List[Type[BaseDetector]]:
    """
    Discover all detector classes từ một module.

    Args:
        module: Python module chứa các detector classes

    Returns:
        List các detector classes
    """
    detectors = []
    for name, obj in inspect.getmembers(module, inspect.isclass):
        if issubclass(obj, BaseDetector) and obj is not BaseDetector:
            detectors.append(obj)
    return detectors


def load_detectors_from_directory(detectors_dir: str) -> Dict[str, Type[BaseDetector]]:
    """
    Auto-load tất cả detector classes từ một directory.

    Args:
        detectors_dir: Đường dẫn đến thư mục chứa detectors

    Returns:
        Dictionary mapping argument -> detector class
    """
    detectors = {}
    detectors_path = Path(detectors_dir)

    if not detectors_path.exists():
        return detectors

    # Import all .py files in the directory
    for module_info in pkgutil.iter_modules([str(detectors_path)]):
        module_name = module_info.name
        spec = importlib.util.spec_from_file_location(
            module_name,
            detectors_path / f"{module_name}.py",
        )

        if spec and spec.loader:
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            # Discover detectors in this module
            found_detectors = discover_detectors_from_module(module)
            for detector_class in found_detectors:
                argument = getattr(detector_class, "ARGUMENT", None)
                if argument:
                    detectors[argument] = detector_class

    return detectors


def initialize_registry(detectors_path: str = "detectors") -> DetectorRegistry:
    """
    Khởi tạo registry và load tất cả detectors.

    Args:
        detectors_path: Đường dẫn đến thư mục detectors

    Returns:
        DetectorRegistry instance
    """
    registry = DetectorRegistry()

    # Load all detectors from directory
    loaded_detectors = load_detectors_from_directory(detectors_path)

    # Register all found detectors
    for argument, detector_class in loaded_detectors.items():
        registry.register(detector_class)

    return registry