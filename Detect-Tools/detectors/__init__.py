"""
SecureScan Detectors Package
Auto-loads all custom detector modules
"""

from .tx_origin import TxOrigin
from .reentrancy import CustomReentrancy

__all__ = [
    "TxOrigin",
    "CustomReentrancy",
]