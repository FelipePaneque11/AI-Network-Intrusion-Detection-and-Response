import json
from datetime import datetime, timezone
from queue import Queue
from threading import Event, Thread
from time import monotonic

from config import configure_environment
from packet_labels import endpoint_label, local_ip_addresses

import scapy.all as scapy
from scapy.layers.inet import TCP
from scapy.layers.dns import DNS
from scapy.all import AsyncSniffer, conf

counter = 0
packets = {}

def get_packet_details(packet, *, include_non_ipv4=False):
    #Skip packets without an IPv4 layer in the console view.
    if not include_non_ipv4 and not packet.haslayer(scapy.IP):
        return

    #-----------------------------------------------------------
    #Extract source and destination addresses
    #-----------------------------------------------------------
    if packet.haslayer(scapy.IP):
        source_ip = packet[scapy.IP].src
        destination_ip = packet[scapy.IP].dst
        protocol = "Other"
    elif packet.haslayer(scapy.IPv6):
        source_ip = packet[scapy.IPv6].src
        destination_ip = packet[scapy.IPv6].dst
        protocol = "IPv6"
    elif packet.haslayer(scapy.ARP):
        source_ip = packet[scapy.ARP].psrc
        destination_ip = packet[scapy.ARP].pdst
        protocol = "ARP"
    else:
        source_ip = getattr(packet, "src", None)
        destination_ip = getattr(packet, "dst", None)
        protocol = packet.name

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

#-------------------------------------------------------
# Label TCP protocols
#-------------------------------------------------------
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

    bits = int(packet[TCP].flags)
    if bits == 0:
        return "None" if names_only else "This TCP packet has no flags set."

    flags = [(name, meaning) for mask, name, meaning in flag_definitions if bits & mask]
    names = " + ".join(name for name, _ in flags)

    if names_only:
        return names
    
    if bits == 0x012:  # SYN + ACK during connection setup
        return "Synchronize + Acknowledge - the sender received the request to connect and is ready to connect too."
    return "  ".join(meaning for _, meaning in flags)

#----------------------------------------------------------
# GET DNS
#----------------------------------------------------------
def get_dns_query(packet):
    if not packet.haslayer(DNS):
        return None

    dns = packet[DNS]

    #qr is 0 for a query and 1 for a response
    if dns.qr != 0 or not dns.qd:
        return None

    #Read the first question and remove the trailing fot for display
    name = dns.qd[0].qname.decode("utf-8", errors="replace")
    return name.removesuffix(".") or "."

#-------------------------------------------------------------
# START CAPTURING PACKETS
#-------------------------------------------------------------
def sniff(on_packet=None, stop_requested=None):
    configure_environment()

    if stop_requested is None:
        stop_requested = Event()

    if on_packet is None:
        #show selected interface
        print("Selected network interface: " + conf.iface.name)
        handle_packet = process_packets
    else:
        local_addresses = local_ip_addresses(conf.ifaces.values())

        def handle_packet(packet):
            details = get_packet_details(packet, include_non_ipv4=True)
            protocol = details["protocol"]
            details["sender"] = endpoint_label(details["source_ip"], protocol,
                                               details["source_port"], local_addresses)
            details["recipient"] = endpoint_label(details["destination_ip"], protocol,
                                                  details["destination_port"], local_addresses)
            details["TCP flags"] = (get_tcp_flag_description(packet, names_only=True)
                                    if protocol == "TCP" else None)
            on_packet(details)

    if stop_requested.is_set():
        return
    
    ready = Event()
    sniffer = AsyncSniffer(prn=handle_packet, store=False, started_callback=ready.set)
    sniffer.start()

    # Scapy can interrupt an idle socket once its startup callback has run.
    while sniffer.thread.is_alive():
        try:
            if stop_requested.is_set() and ready.is_set():
                if sniffer.running:
                    sniffer.stop(join=False)
                break
            sniffer.join(timeout=0.1)
        except KeyboardInterrupt:
            stop_requested.set()
    sniffer.join()

#-------------------------------------------------------------
# GET PACKETS AND ADD A COUNTER
#-------------------------------------------------------------
def process_packets(packet):
    global counter

    details = get_packet_details(packet)
    if details is None:
        return

    counter += 1
    packets[counter] = details
    print(f"Packet {counter}:\n{json.dumps(details, indent=4)}\n")


########################################
# Background capture for the GUI
########################################
class PacketCapture:
    #One background capture session. Users read its events on their own thread

    def __init__(self):
        self.events = Queue(maxsize=5000)
        self._stop_requested = Event()

    def start(self):
        Thread(target=self._run, daemon=True).start()

    def stop(self):
        self._stop_requested.set()

    def _run(self):
        def publish(details):
            self.events.put(("packet", monotonic(), details))

        try:
            sniff(publish, self._stop_requested)
        except Exception as error:
            self.events.put(("error", monotonic(), str(error)))
        else:
            self.events.put(("finished", monotonic(), None))


#start capture only if we call this file directly
if __name__ == "__main__":
    sniff()