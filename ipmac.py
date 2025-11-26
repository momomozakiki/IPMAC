import os
import socket
import sys
import csv
from scapy.all import ARP, Ether, srp, conf
from netifaces import interfaces, ifaddresses, AF_INET
import subprocess

# Suppress Scapy warnings (optional)
conf.verb = 0


def get_local_network():
    """Auto-detect local IP and network (e.g., 192.168.0.0/24)"""
    for iface in interfaces():
        addrs = ifaddresses(iface)
        if AF_INET in addrs:
            for addr_info in addrs[AF_INET]:
                ip = addr_info.get('addr')
                if ip and not ip.startswith("127.") and not ip.startswith("169.254"):
                    # Simple assumption: /24 network
                    network = ".".join(ip.split(".")[:3]) + ".0/24"
                    return ip, network, iface
    return None, None, None


def get_hostname(ip):
    """Resolve IP to hostname with timeout"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.timeout, OSError):
        return "N/A"


def get_vendor(mac):
    """Get vendor from MAC address (first 3 bytes = OUI)"""
    # Simple OUI database (extend as needed)
    oui_map = {
        "00:00:00": "Xerox",
        "00:00:5E": "ICANN",
        "00:0C:29": "VMware",
        "00:0F:4B": "Oracle",
        "00:1A:11": "Intel",
        "00:1B:44": "Raspberry Pi",
        "00:1C:42": "Parallels",
        "00:50:56": "VMware",
        "00:E0:4C": "Realtek",
        "24:5E:BE": "Samsung",
        "3C:78:95": "TP-Link",
        "A4:83:E7": "Google",
        "F8:E4:3B": "HP",
        # Add more from: https://standards.ieee.org/products-services/regauth/oui/
    }
    mac_prefix = mac.upper().replace("-", ":")[:8]
    return oui_map.get(mac_prefix, "Unknown")


def main():
    print("[+] Detecting local network...")
    local_ip, network, iface = get_local_network()
    if not network:
        print("[-] Could not detect local network. Exiting.")
        return

    print(f"[+] Local IP: {local_ip} on interface: {iface}")
    print(f"[+] Scanning network: {network} (ARP probe)")

    # Send ARP requests to entire subnet
    try:
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network),
            timeout=3,
            inter=0.05,        # 50ms between packets
            retry=1
        )
    except OSError as e:
        if "Permission denied" in str(e) or "WinError 10013" in str(e):
            print("\n[!] ERROR: You must run this script as Administrator (Windows) or root (Linux/macOS).")
            print("    On Windows: Right-click Python/PyCharm → 'Run as administrator'")
        else:
            print(f"[!] Unexpected error: {e}")
        return

    if not ans:
        print("[-] No devices found. Is your network active?")
        return

    results = []
    print(f"\n[+] Found {len(ans)} device(s):")
    print("=" * 85)
    print(f"{'IP Address':<16} {'MAC Address':<18} {'Vendor':<20} {'Hostname'}")
    print("=" * 85)

    for sent, received in ans:
        ip = received.psrc
        mac = received.hwsrc.upper()
        vendor = get_vendor(mac)
        hostname = get_hostname(ip)

        print(f"{ip:<16} {mac:<18} {vendor:<20} {hostname}")
        results.append({
            "IP": ip,
            "MAC": mac,
            "Vendor": vendor,
            "Hostname": hostname
        })

    # Save to CSV
    base_name = local_ip.replace(".", "_")
    filename = f"network_scan_{base_name}.csv"
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["IP", "MAC", "Vendor", "Hostname"])
        writer.writeheader()
        writer.writerows(results)

    print(f"\n[+] Results saved to: {os.path.abspath(filename)}")
    print(f"[+] Scan completed successfully!")


if __name__ == "__main__":
    # Optional: Force admin on Windows
    if sys.platform == "win32":
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("[!] Requesting administrator privileges...")
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv), None, 1
            )
            sys.exit()

    main()