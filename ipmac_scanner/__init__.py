"""
IPMAC Scanner - A modular network discovery tool
"""

from .scanner import NetworkScanner
from .config import ScannerConfig

__version__ = "1.0.0"
__all__ = ['NetworkScanner', 'ScannerConfig']