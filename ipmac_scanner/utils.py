import socket
from ipaddress import IPv4Address, IPv4Network
from netifaces import interfaces, ifaddresses, AF_INET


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
        socket.setdefaulttimeout(1)
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.timeout, OSError, socket.gaierror):
        return "N/A"


def get_vendor(mac):
    """Get vendor from MAC address"""
    oui_map = {
        "00:00:00": "Xerox", "00:00:5E": "ICANN", "00:0C:29": "VMware",
        "00:0F:4B": "Oracle", "00:1A:11": "Intel", "00:1B:44": "Raspberry Pi",
        "00:1C:42": "Parallels", "00:50:56": "VMware", "00:E0:4C": "Realtek",
        "24:5E:BE": "Samsung", "3C:78:95": "TP-Link", "A4:83:E7": "Google",
        "F8:E4:3B": "HP", "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
        "B4:2E:99": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
        "00:1D:D9": "OnePlus", "D0:2B:26": "Xiaomi", "AC:DE:48": "Google (Pixel)",
        "70:11:24": "Apple", "8C:85:90": "Apple", "A0:99:9B": "Apple",
        "FC:F1:52": "Sony", "9C:B6:D0": "Dell", "00:1A:6B": "Netgear",
        "00:24:B2": "Cisco", "00:26:B5": "Cisco", "00:23:EB": "Asus",
    }
    mac_prefix = mac.upper().replace("-", ":")[:8]
    return oui_map.get(mac_prefix, "Unknown")


def organize_ips_sequentially(devices, network):
    """Organize IP addresses in sequential order and identify gaps"""
    if not devices:
        return [], []

    network_obj = IPv4Network(network, strict=False)

    # Get all found IPs and convert to integers for sorting
    ip_objects = [IPv4Address(device["ip"]) for device in devices]
    ip_objects.sort()

    # Create sorted device list
    sorted_devices = []
    for ip_obj in ip_objects:
        ip_str = str(ip_obj)
        device = next((d for d in devices if d["ip"] == ip_str), None)
        if device:
            sorted_devices.append(device)

    # Detect gaps in IP sequence
    gaps = []
    if len(ip_objects) > 1:
        for i in range(len(ip_objects) - 1):
            current_ip = ip_objects[i]
            next_ip = ip_objects[i + 1]

            if int(next_ip) - int(current_ip) > 1:
                gap_start = int(current_ip) + 1
                gap_end = int(next_ip) - 1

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