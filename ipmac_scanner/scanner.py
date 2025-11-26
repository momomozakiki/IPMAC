import csv
import os
from scapy.all import ARP, Ether, srp, conf
from .config import ScannerConfig
from .utils import get_local_network, get_hostname_fast, get_vendor, organize_ips_sequentially

# Suppress Scapy warnings
conf.verb = 0


class NetworkScanner:
    """
    Modular network scanner for IP and MAC address discovery

    Features:
    - Configurable ARP scanning parameters
    - Selective data collection (IP, MAC, Vendor, Hostname)
    - Optional file output (CSV or TXT)
    - Easy integration with other applications
    """

    def __init__(self, config=None):
        """
        Initialize scanner with configuration

        Args:
            config (ScannerConfig): Configuration object for scanning behavior
        """
        self.config = config or ScannerConfig()
        self.local_ip = None
        self.network = None
        self.interface = None
        self.results = []
        self.gaps = []

    def detect_network(self):
        """Detect local network information"""
        self.local_ip, self.network, self.interface = get_local_network()
        if not self.network:
            raise RuntimeError("Could not detect local network")
        return self.local_ip, self.network, self.interface

    def scan(self, target_network=None):
        """
        Perform network scan

        Args:
            target_network (str): Specific network to scan (e.g., "192.168.1.0/24")
                                  If None, auto-detects local network

        Returns:
            list: List of discovered devices with requested information
        """
        # Detect network if not provided
        if not target_network:
            self.detect_network()
            target_network = self.network
        else:
            self.network = target_network

        print(f"[+] Scanning network: {target_network}")

        # Create and send ARP requests
        arp_request = ARP(pdst=target_network)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast / arp_request

        try:
            ans, _ = srp(
                arp_request_broadcast,
                timeout=self.config.timeout,
                inter=self.config.inter_packet_delay,
                retry=self.config.retry_count,
                multi=self.config.multi,
                verbose=0
            )
        except (PermissionError, OSError) as e:
            if "Permission denied" in str(e) or "WinError 10013" in str(e):
                raise PermissionError(
                    "Insufficient privileges. Run as Administrator (Windows) or root (Linux/macOS)"
                )
            else:
                raise

        # Process results
        devices = []
        for sent, received in ans:
            ip = received.psrc
            mac = received.hwsrc.upper()

            # Skip local machine if configured
            if self.config.exclude_self and ip == self.local_ip:
                continue

            device = {"ip": ip, "mac": mac}

            # Add vendor information if requested
            if self.config.vendor:
                device["vendor"] = get_vendor(mac)

            # Add hostname if requested
            if self.config.hostname:
                device["hostname"] = get_hostname_fast(ip)

            devices.append(device)

        # Organize results sequentially
        self.results, self.gaps = organize_ips_sequentially(devices, target_network)

        return self.results

    def get_ips(self):
        """Get list of all discovered IP addresses"""
        return [device["ip"] for device in self.results]

    def get_device_by_ip(self, ip):
        """Get device information by IP address"""
        for device in self.results:
            if device["ip"] == ip:
                return device
        return None

    def get_network_info(self):
        """Get network information and statistics"""
        if not self.network:
            return None

        from ipaddress import IPv4Network
        network_obj = IPv4Network(self.network, strict=False)
        total_ips = network_obj.num_addresses - 2  # Exclude network and broadcast
        utilization = (len(self.results) / total_ips) * 100 if total_ips > 0 else 0

        return {
            "network": self.network,
            "local_ip": self.local_ip,
            "interface": self.interface,
            "total_ips": total_ips,
            "active_devices": len(self.results),
            "utilization_percent": round(utilization, 1),
            "available_ips": total_ips - len(self.results),
            "ip_gaps": self.gaps
        }

    def save_results(self, filename=None, format_type=None):
        """
        Save results to file

        Args:
            filename (str): Output filename
            format_type (str): Output format ('csv' or 'txt')

        Returns:
            str: Path to saved file, or None if not saved
        """
        if not self.config.save_to_file and filename is None:
            return None

        format_type = format_type or self.config.output_format
        filename = filename or self.config.output_filename

        if not filename:
            base_name = self.local_ip.replace(".", "_") if self.local_ip else "network"
            filename = f"network_scan_{base_name}.{format_type}"

        try:
            if format_type.lower() == "csv":
                self._save_csv(filename)
            else:
                self._save_txt(filename)

            return os.path.abspath(filename)
        except IOError as e:
            print(f"[!] Error saving results: {e}")
            return None

    def _save_csv(self, filename):
        """Save results to CSV file"""
        if not self.results:
            return

        fieldnames = ["ip", "mac"]
        if self.config.vendor:
            fieldnames.append("vendor")
        if self.config.hostname:
            fieldnames.append("hostname")

        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(self.results)

    def _save_txt(self, filename):
        """Save results to text file"""
        with open(filename, "w", encoding="utf-8") as f:
            f.write("Network Scan Results\n")
            f.write("===================\n\n")

            for device in self.results:
                f.write(f"IP: {device['ip']}\n")
                f.write(f"MAC: {device['mac']}\n")
                if self.config.vendor:
                    f.write(f"Vendor: {device.get('vendor', 'N/A')}\n")
                if self.config.hostname:
                    f.write(f"Hostname: {device.get('hostname', 'N/A')}\n")
                f.write("\n")

    def print_results(self):
        """Print formatted results to console"""
        if not self.results:
            print("No devices found.")
            return

        # Determine column widths
        columns = ["IP Address", "MAC Address"]
        if self.config.vendor:
            columns.append("Vendor")
        if self.config.hostname:
            columns.append("Hostname")

        # Print header
        header = " | ".join(columns)
        separator = "=" * len(header)
        print(f"\n{header}")
        print(separator)

        # Print devices
        for device in self.results:
            line = f"{device['ip']:<15} {device['mac']:<17}"
            if self.config.vendor:
                line += f" {device.get('vendor', 'N/A'):<20}"
            if self.config.hostname:
                line += f" {device.get('hostname', 'N/A')}"
            print(line)

        # Print summary
        info = self.get_network_info()
        if info:
            print(f"\n[Network Summary]")
            print(f"  Devices found: {info['active_devices']}")
            print(f"  Network: {info['network']}")
            print(f"  Utilization: {info['utilization_percent']}%")