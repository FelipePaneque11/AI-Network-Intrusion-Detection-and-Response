import json
import scapy.all as scapy
from datetime import datetime, timezone

counter = 0
packets = {}

def process_packets(packet):
    global counter

    #Skip packets without an IPv4 layer.
    if not packet.haslayer(scapy.IP):
        return

    #---------------------------------------------------------
    #Extract source and destination IP Addresses
    #---------------------------------------------------------
    
    source_ip = packet[scapy.IP].src
    destination_ip = packet[scapy.IP].dst
    source_port = None
    destination_port = None
    packet_size = len(packet)
    timestamp = float(packet.time)
    tcp_flags = None

    #timestamp format
    dt_object = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    time = dt_object.strftime(" %H:%M:%S %d-%m-%Y")


    #-------------------------------------------------------
    #TCP Flags
    # [S]	SYN	Initiates a TCP connection
    # [A]	ACK	Acknowledges received data
    # [F]	FIN	Requests connection termination
    # [R]	RST	Resets a connection
    # [P]	PSH	Requests prompt delivery of data
    # [U]	URG	Indicates urgent data
    #-------------------------------------------------------
    

    #---------------------------------------------------------
    # Identify the protocol and extract available ports
    #---------------------------------------------------------

    if packet.haslayer(scapy.TCP):
        protocol = "TCP"
        source_port = packet[scapy.TCP].sport
        destination_port = packet[scapy.TCP].dport
        tcp_flags = get_tcp_flag_description(packet)
    elif packet.haslayer(scapy.UDP):
        protocol = "UDP"
        source_port = packet[scapy.UDP].sport
        destination_port = packet[scapy.UDP].dport

    elif packet.haslayer(scapy.ICMP):
        protocol = "ICMP"

    else:
        protocol = "Other"

    counter += 1
    packets[counter] = {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "DNS": get_dns_query(packet),
        "Packet size": packet_size,
        "Time": time,
        "TCP Flag": tcp_flags,
        "Timestamp": timestamp
    }

    #Print as json format
    print(f"Packet {counter}:\n{json.dumps(packets[counter], indent=4)}\n")

def get_tcp_flag_description(packet):
    flags = str(packet[scapy.TCP].flags)

    descriptions = []

    # Check each TCP flag
    if "S" in flags:
        descriptions.append("SYN - Initiates a TCP connection")

    if "A" in flags:
        descriptions.append("ACK - Acknowledges received data")

    if "F" in flags:
        descriptions.append("FIN - Requests connection termination")

    if "R" in flags:
        descriptions.append("RST - Resets a connection")

    if "P" in flags:
        descriptions.append("PSH - Requests prompt delivery of data")

    if "U" in flags:
        descriptions.append("URG - Indicates urgent data")

    if "E" in flags:
        descriptions.append("ECE - ECN-related congestion signalling")

    if "C" in flags:
        descriptions.append("CWR - Congestion Window Reduced")

    if "N" in flags:
        descriptions.append("NS - ECN Nonce Sum (historical)")

    if not descriptions:
        return "No TCP flags set"

    return " | ".join(descriptions)

def get_dns_query(packet):
    if not packet.haslayer(scapy.DNS):
        return None

    dns = packet[scapy.DNS]

    #qr is 0 for a query and 1 for a response
    if dns.qr != 0 or not dns.qd:
        return None

    #Read the first question and remove the trailing fot for display
    name = dns.qd[0].qname.decode("utf-8", errors="replace")
    return name.removesuffix(".") or "."


def sniff():
    #show selected interface
    print("Selected network interface: " + scapy.conf.iface.name)

    scapy.sniff(
        store=False,
        prn=process_packets
    )

#start capture only if we call this file directly
if __name__ == "__main__":
    sniff()