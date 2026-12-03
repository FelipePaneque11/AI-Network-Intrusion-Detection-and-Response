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


def local_ip_addresses(interfaces):
    addresses = {"127.0.0.1", "::1"}
    for interface in interfaces:
        for family in (4, 6):
            for value in interface.ips.get(family, ()):
                address = ip_address(value.split("%")[0])
                if not address.is_unspecified and not address.is_multicast:
                    addresses.add(str(address))
    return addresses


def endpoint_label(address, protocol, port, local_addresses):
    if not address:
        return ""
    if address in local_addresses:
        return f"Your computer ({address})"
    service = PORT_SERVICES.get((protocol, port))
    if service:
        return f"Likely {service} ({address})"
    return address
