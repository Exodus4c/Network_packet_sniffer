from scapy.all import sniff, IP, TCP, UDP
import datetime
log_file = open("traffic_log.txt", "a")
def process_packet(packet):
    time = datetime.datetime.now().strftime("%H:%M:%S")

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = "Other"

        if packet.haslayer(TCP):
            proto = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            print(f"[{time}] TCP {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

        elif packet.haslayer(UDP):
            proto = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(f"[{time}] UDP {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

        else:
            print(f"[{time}] {proto} {src_ip} -> {dst_ip}")
        def process_packet(packet):
             time = datetime.datetime.now().strftime("%H:%M:%S")

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        
        suspicious_ports = [21, 22, 23, 3389]

        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport

            print(f"[{time}] TCP {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

            #  SUSPICIOUS DETECTION (THIS IS THE IMPORTANT PART)
            if dst_port in suspicious_ports:
                print("⚠️ ALERT: Suspicious port activity detected!")

        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(f"[{time}] UDP {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
            log_file.write(f"[{time}] TCP {src_ip}:{src_port} -> {dst_ip}:{dst_port}\n")
            log_file.flush()

print("Starting Packet Sniffer... Press CTRL+C to stop.")

sniff(prn=process_packet, store=False)