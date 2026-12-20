from collections import OrderedDict

# TCP flag values
FIN = 0x01
SYN = 0x02
RST = 0x04
ACK = 0x10

# Handles the detection of potential port scanning activity
class PortScanDetector:

#local_addresses - Identifies IP addresses belonging to our computer
#threshold - Number of distinct ports required to trigger a warning
#window_seconds	- How long connection attempts remain relevant
#attempts - Stores previously observed connection attempts
#next_cleanup - Determines when to remove inactive records

    def __init__(self, local_addresses, threshold=5, window_seconds=10):
        self.local_addresses = local_addresses
        self.threshold = threshold
        self.window_seconds = window_seconds

        self.attempts = {}
        self.next_cleanup = 0

    def is_connection_attempt(self, packet, flags):

        #ignore packets that are not TCP
        if packet["protocol"] != "TCP":
            return False

        #Check if the SYN flag is present - Only SYNCHRONIZE flags should pass through
        if not flags & SYN:
            return False

        #Ignore acknowledgements, resets and termination flags
        if flags & (ACK | RST | FIN):
            return False

        #Ignore connections initiated by our own computer
        if packet["source_ip"] in self.local_addresses:
            return False

        #check if the destination is our computer, if not we descart.
        if packet["destination_ip"] not in self.local_addresses:
            return False

        #Only SYN connection attempts where destination is our computer passes through.
        return True

    #Sliding window - removed ports that passed 10 seconds.
    def remove_expired_ports(self, ports, now):
        #Go through each port and its latests timestamps
        for port, last_seen in list(ports.items()):
            #calculate how long ago the attempt occured
            age = now - last_seen

            #remove attempts outside the sliding window
            if age >= self.window_seconds:
                del ports[port]

    #clear the dictionary with empty connections.
    def cleanup(self, now):
        #avoid checking every device on every packet
        if now < self.next_cleanup:
            return

        #Go through every recorded pair of connections
        for pair, ports in list(self.attempts.items()):
            
            #remove expired connection attempts
            self.remove_expired_ports(ports, now)

            #remove the pair if it has no recent attempts
            if not ports:
                del self.attempts[pair]

        #Schedule the next cleanup
        self.next_cleanup = now + self.window_seconds

    def observe(self, packet, flags, now):

        #Periodically clean up inactive devices
        self.cleanup(now)

        #Only process incoming TCP connection attempts
        if not self.is_connection_attempt(packet, flags):
            return 

        #Extract the relevant information
        source = packet["source_ip"]
        destination = packet["destination_ip"]
        port = packet["destination_port"]

        #ignore packets with missing information
        if not source or port is None:
            return

        #Create a unique identifier for this pair of devices
        pair = (source, destination)

        #Create an empty dictionary if this pair is new
        if pair not in self.attempts:
            self.attempts[pair] = {}

        #retrieve the dictionary for this pair
        ports = self.attempts[pair]

        #Remove expired ports before recording the attempt
        self.remove_expired_ports(ports, now)

        #Count the number of distinct ports before the new attempt
        previous_count = len(ports)

        #Store the destination port and its latest timestamp
        ports[port] = now

        #Count the number of distinct ports after the new attempt
        current_count = len(ports)

        #Check if the number of distinct ports crossed the threshold
        if previous_count < self.threshold and current_count >= self.threshold:
            #return a security warning
            return (
                f"Possible port scan. {source} tried {current_count} different "
                f"TCP ports on {destination} within {self.window_seconds} seconds."
            ) 

        #no suspicious activity detected
        return None

#-------------------------------------------------
# Testing it
#-------------------------------------------------
if __name__ == "__main__":

    local_addresses = {"192.168.1.10"}

    detector = PortScanDetector(local_addresses)

    # Simulate an incoming TCP packet
    packet = {
        "source_ip": "192.168.1.15",
        "destination_ip": "192.168.1.10",
        "destination_port": 22,
        "protocol": "TCP"
    }

    # First connection attempt
    detector.observe(packet, SYN, 1.0)

    # Second connection attempt
    packet["destination_port"] = 80
    detector.observe(packet, SYN, 2.0)

    # Third connection attempt
    packet["destination_port"] = 443
    detector.observe(packet, SYN, 3.0)

    # Repeated connection attempt to port 443
    detector.observe(packet, SYN, 4.0)

    # Connection attempt from another device
    packet["source_ip"] = "192.168.1.20"
    packet["destination_port"] = 53
    detector.observe(packet, SYN, 5.0)

    print(detector.attempts)

    print("\n--- Before expiration ---")
    print(detector.attempts)

    # Simulate another attempt at second 13
    packet["source_ip"] = "192.168.1.15"
    packet["destination_port"] = 8080

    detector.observe(packet, SYN, 13.0)

    print("\n--- After 13 seconds ---")
    print(detector.attempts)

    # Simulate cleanup at second 25
    detector.cleanup(25.0)

    print("\n--- After 25 seconds ---")
    print(detector.attempts)

    print("\n--- Testing port scan detection ---")
    packet["source_ip"] = "192.168.1.15"

    # Each tuple contains (timestamp, destination port)
    attempts = [
        (26, 22),
        (27, 80),
        (28, 443),
        (29, 443),
        (30, 8080),
        (31, 8443),
        (32, 8443),
        (33, 53),
        (37, 25)
    ]

    # Simulate each incoming connection attempt
    for now, port in attempts:

        packet["destination_port"] = port

        # Check if the detector returns a warning
        warning = detector.observe(packet, SYN, now)

        # Display the warning if one was generated
        if warning:
            print(f"{now}s - {warning}")