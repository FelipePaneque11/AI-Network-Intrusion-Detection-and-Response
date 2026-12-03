import json
import scapy.all as scapy
from datetime import datetime, timezone

counter = 0
packets = {}

def get_packet_details(packet):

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

    return {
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

def get_tcp_flag_description(packet, *, names_only=False):
    """Return a plain-language explanation, or just the flag names for a table cell."""
    # TCP control bits in display order. A packet can carry several at once.
    flag_definitions = (
        (0x002, "SYN", "Synchronize - the sender wants to open a connection."),
        (0x001, "FIN", "Finish - the sender has finished sending. The other device can still send data."),
        (0x004, "RST", "Reset - the sender is refusing or resetting the connection."),
        (0x008, "PSH", "Push - the sender asks the receiving device to pass data to its app promptly."),
        (0x010, "ACK", "Acknowledge - the sender confirms what it has received so far."),
        (0x020, "URG", "Urgent - the sender marks some data for urgent handling."),
        (0x040, "ECE", "Explicit Congestion Notification Echo - helps the devices exchange information about network congestion."),
        (0x080, "CWR", "Congestion Window Reduced - helps signal how the sender handles network congestion."),
        (0x100, "AE", "Accurate ECN - helps the devices track network congestion more precisely."),
    )

    bits = int(packet[scapy.TCP].flags)
    if bits == 0:
        return "None" if names_only else "This TCP packet has no flags set."

    flags = [(name, meaning) for mask, name, meaning in flag_definitions if bits & mask]
    names = " + ".join(name for name, _ in flags)
    if names_only:
        return names
    if bits == 0x012:  # SYN + ACK during connection setup
        return "Synchronize + Acknowledge - the sender received the request to connect and is ready to connect too."
    return "  ".join(meaning for _, meaning in flags)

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

def process_packets(packet):
    global counter

    details = get_packet_details(packet)
    if details is None:
        return

    counter += 1
    packets[counter] = details
    print(f"Packet {counter}:\n{json.dumps(details, indent=4)}\n")


#start capture only if we call this file directly
if __name__ == "__main__":
    sniff()