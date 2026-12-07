import sys
from pathlib import Path

# Make the project modules available when this script is run directly.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from packet_labels import endpoint_label

local_ip = "192.0.2.10"
remote_ip = "198.51.100.20"
local_addresses = {local_ip}

# Your own computer should be recognised even when it uses port 443.
assert endpoint_label(local_ip, "TCP", 443, local_addresses) == f"Your computer ({local_ip})"
# A remote endpoint on port 443 should get the qualified HTTPS label.
assert endpoint_label(remote_ip, "TCP", 443, local_addresses) == f"Likely secure web (HTTPS) ({remote_ip})"
# An unfamiliar port should leave the remote IP visible on its own.
assert endpoint_label(remote_ip, "TCP", 49152, local_addresses) == remote_ip

print("3 endpoint label checks passed")


# Input supplied to the function | Expected 

# Local IP, TCP, port 443        | Your computer (192.0.2.10)
# Remote IP, TCP port 443	     | Likely secure web (HTTPS) (198.51.100.20)
# Remote IP, TCP port 49152	     | 198.51.100.20
