from dataclasses import dataclass
from typing import Optional


@dataclass
class ScannerConfig:
    """Configuration for network scanning"""
    # Information to collect
    ip_address: bool = True
    mac_address: bool = True
    vendor: bool = False
    hostname: bool = False

    # ARP scan settings
    timeout: float = 1.0
    inter_packet_delay: float = 0.001
    retry_count: int = 0
    multi: bool = True

    # Output settings
    save_to_file: bool = False
    output_filename: Optional[str] = None
    output_format: str = "txt"  # csv, txt

    # Filter settings
    exclude_self: bool = True

    def __post_init__(self):
        """Validate configuration"""
        if self.timeout < 0.1:
            raise ValueError("Timeout must be at least 0.1 seconds")
        if self.inter_packet_delay < 0.0001:
            raise ValueError("Inter-packet delay must be at least 0.0001 seconds")