from scapy.all import ARP, Ether, srp
import sys

def scan(ip_range):
    print(f"[*] Scanning Network: {ip_range}")
    
    # Create ARP packet
    arp_request = ARP(pdst=ip_range)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request
    
    # Send and receive
    answered_list = srp(packet, timeout=2, verbose=False)[0]

    clients = []
    for element in answered_list:
        client_dict = {"ip": element[1].psrc, "mac": element[1].hwsrc}
        clients.append(client_dict)
    
    return clients

def display_results(results):
    print("\nIP Address\t\tMAC Address")
    print("-" * 50)
    for client in results:
        print(f"{client['ip']}\t\t{client['mac']}")

if __name__ == "__main__":
    # Standard local IP range
    target = "192.168.1.1/24"
    try:
        scan_results = scan(target)
        display_results(scan_results)
    except KeyboardInterrupt:
        print("\n[!] Stopped by user.")


