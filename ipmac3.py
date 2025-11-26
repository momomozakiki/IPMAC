import os
import socket
import sys
import csv
from scapy.all import ARP, Ether, srp, conf
from netifaces import interfaces, ifaddresses, AF_INET
import concurrent.futures
from ipaddress import IPv4Address

# Suppress Scapy warnings
conf.verb = 0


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


def get_hostname_fast(ip):
    """Fast hostname resolution with proper exception handling"""
    try:
        socket.setdefaulttimeout(1)  # 1 second timeout
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.timeout, OSError, socket.gaierror):
        return "N/A"


def get_vendor(mac):
    """Get vendor from MAC address with expanded OUI database"""
    oui_map = {
        # Existing entries
        "00:00:00": "Xerox", "00:00:5E": "ICANN", "00:0C:29": "VMware",
        "00:0F:4B": "Oracle", "00:1A:11": "Intel", "00:1B:44": "Raspberry Pi",
        "00:1C:42": "Parallels", "00:50:56": "VMware", "00:E0:4C": "Realtek",
        "24:5E:BE": "Samsung", "3C:78:95": "TP-Link", "A4:83:E7": "Google",
        "F8:E4:3B": "HP", "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
        "B4:2E:99": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",

        # Expanded common vendors
        "00:1D:D9": "OnePlus", "D0:2B:26": "Xiaomi", "AC:DE:48": "Google (Pixel)",
        "70:11:24": "Apple", "8C:85:90": "Apple", "A0:99:9B": "Apple",
        "FC:F1:52": "Sony", "9C:B6:D0": "Dell", "00:1A:6B": "Netgear",
        "00:24:B2": "Cisco", "00:26:B5": "Cisco", "00:23:EB": "Asus",
        "00:1F:1F": "D-Link", "00:25:86": "LG", "00:1E:68": "Nokia",
        "00:1C:B3": "Huawei", "00:18:82": "Huawei", "00:1B:FC": "Lenovo",
        "00:22:64": "ZTE", "00:12:1C": "ARRIS", "00:14:6C": "Motorola",
        "00:19:15": "Acer", "00:21:6A": "Toshiba", "00:26:5D": "Seagate",
        "00:1B:63": "Western Digital", "00:13:10": "Linksys",
        "00:1E:8C": "Samsung", "00:12:EE": "Samsung", "00:0D:48": "Samsung",
        "00:1B:98": "Amazon", "00:1C:62": "Amazon", "00:22:69": "Roku",
        "00:23:7D": "Belkin", "00:1E:5A": "NETGEAR", "00:24:2B": "NETGEAR",
        "00:1F:33": "NETGEAR", "00:1B:2F": "NETGEAR", "00:22:3F": "NETGEAR",
    }
    mac_prefix = mac.upper().replace("-", ":")[:8]
    return oui_map.get(mac_prefix, "Unknown")


def fast_arp_scan(network):
    """Optimized ARP scanning with better error handling"""
    print(f"[+] Fast scanning {network}...")

    # Create ARP request
    arp_request = ARP(pdst=network)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request

    try:
        # Fast scanning parameters
        ans, _ = srp(
            arp_request_broadcast,
            timeout=1,  # Reduced timeout
            inter=0.001,  # 1ms between packets (much faster)
            retry=0,  # No retries for speed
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


def main():
    print("[+] Detecting local network...")
    local_ip, network, iface = get_local_network()
    if not network:
        print("[-] Could not detect local network.")
        return

    print(f"[+] Local IP: {local_ip} on {iface}")
    print(f"[+] Network: {network}")

    # Fast ARP scan
    try:
        ans = fast_arp_scan(network)
    except (PermissionError, OSError) as e:
        if "Insufficient privileges" in str(e):
            return  # Error already printed
        print(f"[!] Unexpected error during scan: {e}")
        return

    if not ans:
        print("[-] No devices found.")
        return

    # Process results
    results = []
    print(f"\n[+] Found {len(ans)} device(s):")
    print("=" * 85)
    print(f"{'IP Address':<16} {'MAC Address':<18} {'Vendor':<20} {'Hostname'}")
    print("=" * 85)

    # Use thread pool for parallel hostname resolution
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        future_to_ip = {}
        for sent, received in ans:
            ip = received.psrc
            mac = received.hwsrc.upper()
            vendor = get_vendor(mac)

            # Skip local machine (optional)
            if ip == local_ip:
                continue

            future = executor.submit(get_hostname_fast, ip)
            future_to_ip[future] = (ip, mac, vendor)

        for future in concurrent.futures.as_completed(future_to_ip):
            ip, mac, vendor = future_to_ip[future]
            try:
                hostname = future.result()
            except Exception as e:
                hostname = "N/A"

            print(f"{ip:<16} {mac:<18} {vendor:<20} {hostname}")
            results.append({
                "IP": ip, "MAC": mac, "Vendor": vendor, "Hostname": hostname
            })

    # Sort results by IP address for better readability
    try:
        results.sort(key=lambda x: IPv4Address(x["IP"]))
    except Exception:
        # Fallback: simple string sort if IPv4Address fails
        results.sort(key=lambda x: x["IP"])

    # Save results
    base_name = local_ip.replace(".", "_")
    filename = f"network_scan_{base_name}.csv"
    try:
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["IP", "MAC", "Vendor", "Hostname"])
            writer.writeheader()
            writer.writerows(results)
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