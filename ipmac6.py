#!/usr/bin/env python3
"""
Example usage of the IPMAC Scanner package
"""

import sys
import os

# Add the package to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from ipmac_scanner import NetworkScanner, ScannerConfig


def example_basic_scan():
    """Basic scan with default settings"""
    print("=== Basic Network Scan ===")
    scanner = NetworkScanner()
    devices = scanner.scan()
    scanner.print_results()
    return scanner


def example_custom_config():
    """Scan with custom configuration"""
    print("\n=== Custom Configuration Scan ===")

    config = ScannerConfig(
        ip_address=True,
        mac_address=True,
        vendor=True,
        hostname=True,
        timeout=2.0,
        inter_packet_delay=0.002,
        save_to_file=True,
        output_format="csv"
    )

    scanner = NetworkScanner(config)
    devices = scanner.scan()
    scanner.print_results()

    # Save results
    filename = scanner.save_results("my_network_scan.csv")
    if filename:
        print(f"\n[+] Results saved to: {filename}")

    return scanner


def example_integration():
    """Example of integrating with another application"""
    print("\n=== Integration Example ===")

    # Quick scan to get IP list
    scanner = NetworkScanner()
    devices = scanner.scan()

    # Get list of IPs for other applications
    ip_list = scanner.get_ips()
    print(f"Discovered IPs: {ip_list}")

    # Let user select an IP
    if ip_list:
        print("\nSelect an IP to communicate with:")
        for i, ip in enumerate(ip_list, 1):
            print(f"  {i}. {ip}")

        try:
            choice = int(input("Enter number: ")) - 1
            if 0 <= choice < len(ip_list):
                selected_ip = ip_list[choice]
                device_info = scanner.get_device_by_ip(selected_ip)
                print(f"\nSelected device: {device_info}")

                # Here you would integrate with your application
                # For example: connect_to_device(selected_ip)

        except (ValueError, IndexError):
            print("Invalid selection")

    return scanner


def example_specific_network():
    """Scan a specific network"""
    print("\n=== Specific Network Scan ===")

    scanner = NetworkScanner()

    # Scan specific network
    devices = scanner.scan("192.168.1.0/24")
    scanner.print_results()

    # Get network information
    info = scanner.get_network_info()
    print(f"\nNetwork Information: {info}")

    return scanner


if __name__ == "__main__":
    # Run examples
    print("Scanner 1")
    scanner1 = example_basic_scan()
    print("Scanner 2")
    scanner2 = example_custom_config()
    print("Scanner 3")
    scanner3 = example_integration()
    # scanner4 = example_specific_network()  # Uncomment to test specific network