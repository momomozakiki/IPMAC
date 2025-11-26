from scapy.all import *
print("Scapy version:", conf.version)

# Test if pcap is available
if conf.use_pcap:
    print("[+] Using Npcap/libpcap")
else:
    print("[-] Npcap NOT detected")

# Test sending an ARP request (must run as admin)
try:
    ans, unans = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst="192.168.0.1"), timeout=1, verbose=0)
    print(f"[+] ARP test: {len(ans)} response(s)")
except Exception as e:
    print(f"[!] ARP test failed: {e}")