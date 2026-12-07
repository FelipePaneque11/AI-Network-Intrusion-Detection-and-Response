#Friendly labels for local addresses and common network services.
from ipaddress import ip_address

PORT_SERVICES = { 
    ("TCP", 22): "remote login (SSH)",
    ("TCP", 53): "name lookup (DNS)",
    ("UDP", 53): "name lookup (DNS)",
    ("TCP", 80): "web (HTTP)",
    ("TCP", 443): "secure web (HTTPS)",
    ("UDP", 443): "secure web (HTTPS)",
    ("UDP", 123): "clock sync",
    ("UDP", 5353): "local device discovery",
}

# Collects the local IP addresses of the supplied network interfaces and returns them as a set
def local_ip_addresses(interfaces):
    #IPV4 and IPV6
    addresses = {"127.0.0.1", "::1"}
    for interface in interfaces:
        for family in (4, 6):
            for value in interface.ips.get(family, ()):
                
                #Removes any IPv6 scope identifier and converts the remaining text into an IP address object.
                #For Example: fe80::1234%eth0 → fe80::1234
                address = ip_address(value.split("%")[0])
                
                if not address.is_unspecified and not address.is_multicast:
                    addresses.add(str(address))
    return addresses

# Creates a readable label for a network endpoint using its IP address, protocol, and port.
def endpoint_label(address, protocol, port, local_addresses):

    if not address:
        return ""
    
    #If the IP Address belongs to the user computer, label it as "Your computer + IP"
    if address in local_addresses:
        return f"Your computer ({address})"

    #Otherwise, look up the protocol and port in the dictionary and label it: 
    #Likely secure web (HTTPS) (93.184.216.34)
    service = PORT_SERVICES.get((protocol, port))
    if service:
        return f"Likely {service} ({address})"
    return address
