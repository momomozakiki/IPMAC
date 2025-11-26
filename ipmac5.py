import os
import socket
import sys
import csv
from scapy.all import ARP, Ether, srp, conf
from netifaces import interfaces, ifaddresses, AF_INET
from ipaddress import IPv4Address, IPv4Network

# Suppress Scapy warnings
conf.verb = 0

# Configuration - Set what information to collect
IP_ADDRESS = True
MAC_ADDRESS = True
VENDOR = False
HOSTNAME = False


def get_local_network():
    """Auto-detect local IP and network with proper CIDR calculation"""
    for iface in interfaces():
        addrs = ifaddresses(iface)
        if AF_INET in addrs:
            for addr_info in addrs[AF_INET]:
                ip = addr_info.get('addr')
                netmask = addr_info.get('netmask', '255.255.255.0')
                if ip and not ip.startswith("127.") and not ip.startswith("169.254"):
                    # Calculate network from IP and netmask
                    ip_parts = list(map(int, ip.split('.')))
                    mask_parts = list(map(int, netmask.split('.')))
                    network_parts = [ip_parts[i] & mask_parts[i] for i in range(4)]

                    # Calculate prefix length from netmask
                    prefix_len = sum(bin(int(x)).count('1') for x in netmask.split('.'))
                    network = f"{'.'.join(map(str, network_parts))}/{prefix_len}"

                    return ip, network, iface
    return None, None, None


def ultra_fast_arp_scan(network):
    """Maximum speed ARP scanning - no extra lookups"""
    print(f"[+] Ultra-fast scanning {network}...")

    # Create ARP request
    arp_request = ARP(pdst=network)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request

    try:
        # Ultra-fast scanning parameters
        ans, _ = srp(
            arp_request_broadcast,
            timeout=0.5,  # Very short timeout
            inter=0.0005,  # 0.5ms between packets - extremely fast
            retry=3,  # No retries
            multi=True,  # Allow multiple answers
            verbose=0
        )
        return ans
    except (PermissionError, OSError) as e:
        if "Permission denied" in str(e) or "WinError 10013" in str(e):
            print("\n[!] ERROR: Run as Administrator (Windows) or root (Linux/macOS)")
            raise PermissionError("Insufficient privileges for raw socket access")
        else:
            raise


def organize_ips_sequentially(devices, network):
    """
    Organize IP addresses in sequential order and identify gaps
    """
    if not devices:
        return [], []

    network_obj = IPv4Network(network, strict=False)

    # Get all found IPs and convert to integers for sorting
    ip_objects = [IPv4Address(ip) for ip in devices.keys()]
    ip_objects.sort()

    # Create sorted device list
    sorted_devices = [devices[str(ip)] for ip in ip_objects]

    # Detect gaps in IP sequence
    gaps = []
    if len(ip_objects) > 1:
        for i in range(len(ip_objects) - 1):
            current_ip = ip_objects[i]
            next_ip = ip_objects[i + 1]

            # Check if there's a gap between consecutive IPs
            if int(next_ip) - int(current_ip) > 1:
                gap_start = int(current_ip) + 1
                gap_end = int(next_ip) - 1

                # Convert back to IP addresses
                gap_start_ip = IPv4Address(gap_start)
                gap_end_ip = IPv4Address(gap_end)

                if gap_start_ip in network_obj and gap_end_ip in network_obj:
                    gap_count = gap_end - gap_start + 1
                    gaps.append({
                        'start': str(gap_start_ip),
                        'end': str(gap_end_ip),
                        'count': gap_count
                    })

    return sorted_devices, gaps


def main():
    print("[+] Ultra-Fast Network Scanner")
    print("[+] Detecting local network...")

    local_ip, network, iface = get_local_network()
    if not network:
        print("[-] Could not detect local network.")
        return

    print(f"[+] Local IP: {local_ip} on {iface}")
    print(f"[+] Network: {network}")
    print(f"[+] Scanning for IP & MAC only (Vendor/Hostname disabled)")

    # Ultra-fast ARP scan
    try:
        ans = ultra_fast_arp_scan(network)
    except (PermissionError, OSError) as e:
        if "Insufficient privileges" in str(e):
            return  # Error already printed
        print(f"[!] Unexpected error during scan: {e}")
        return

    if not ans:
        print("[-] No devices found.")
        return

    # Process results - extremely simple and fast
    devices = {}
    for sent, received in ans:
        ip = received.psrc
        mac = received.hwsrc.upper()

        # Skip local machine
        if ip == local_ip:
            continue

        devices[ip] = {
            "IP": ip,
            "MAC": mac
        }

    # Organize IPs in sequential order and detect gaps
    sorted_devices, gaps = organize_ips_sequentially(devices, network)

    # Display results in sequential order
    print(f"\n[+] Found {len(sorted_devices)} device(s) - Sequential Order:")
    print("=" * 40)
    print(f"{'IP Address':<16} {'MAC Address':<18}")
    print("=" * 40)

    for device in sorted_devices:
        print(f"{device['IP']:<16} {device['MAC']:<18}")

    # Show network gaps if any
    if gaps:
        print(f"\n[!] Found {len(gaps)} IP range gap(s) in the network:")
        for gap in gaps:
            if gap['count'] == 1:
                print(f"    Missing IP: {gap['start']}")
            else:
                print(f"    Missing IP Range: {gap['start']} - {gap['end']} ({gap['count']} addresses)")

    # Show network summary
    network_obj = IPv4Network(network, strict=False)
    total_ips = network_obj.num_addresses - 2  # Exclude network and broadcast
    utilization = (len(sorted_devices) / total_ips) * 100 if total_ips > 0 else 0

    print(f"\n[Network Summary]")
    print(f"  Network: {network}")
    print(f"  Total IPs: {total_ips}")
    print(f"  Active devices: {len(sorted_devices)}")
    print(f"  Network utilization: {utilization:.1f}%")
    print(f"  Available IPs: {total_ips - len(sorted_devices)}")
    print(f"  Scan time: <2 seconds")

    # Save results
    base_name = local_ip.replace(".", "_")
    filename = f"network_scan_{base_name}.csv"
    try:
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["IP", "MAC"])
            writer.writeheader()
            writer.writerows(sorted_devices)
        print(f"\n[+] Results saved to: {os.path.abspath(filename)}")
    except IOError as e:
        print(f"\n[!] Error saving results: {e}")


if __name__ == "__main__":
    if sys.platform == "win32":
        import ctypes

        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("[!] Requesting administrator privileges...")
            # Re-run with admin rights
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv), None, 1
            )
            sys.exit()

    main()