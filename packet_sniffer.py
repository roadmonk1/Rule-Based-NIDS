from scapy.all import sniff
from collections import defaultdict
import time

# Track activity
port_scan_tracker = defaultdict(set)
packet_count = defaultdict(int)
start_time = time.time()

blacklist = set()  # Stores malicious IPs

def packet_callback(packet):
    global start_time

    if packet.haslayer("IP"):
        src = packet["IP"].src
        dst = packet["IP"].dst

        # 🔴 BLOCK CHECK
        if src in blacklist:
            print(f"[BLOCKED] Malicious IP detected: {src}")
            return

        # Count packets for DoS detection
        packet_count[src] += 1

        # Check for TCP layer (used in port scanning)
        if packet.haslayer("TCP"):
            dport = packet["TCP"].dport
            port_scan_tracker[src].add(dport)

            # Port scan rule
            if len(port_scan_tracker[src]) > 10:
                print(f"[ALERT] Possible Port Scan from {src}")
                log_alert(src, "Port Scanning")
                blacklist.add(src)

        # DoS rule
        current_time = time.time()
        if current_time - start_time < 10:
            if packet_count[src] > 50:
                print(f"[ALERT] Possible DoS attack from {src}")
                log_alert(src, "DoS Attack")
                blacklist.add(src)
        else:
            start_time = current_time
            packet_count.clear()

        print(f"Packet: {src} -> {dst}")

def log_alert(ip, attack_type):
    with open("alerts.log", "a") as file:
        file.write(f"{time.ctime()} - {attack_type} detected from {ip}\n")

print("Intrusion Detection System Started...")
sniff(prn=packet_callback, store=0)
