"""Never let a stranger's link make our server connect somewhere private.

People send us links and we open them. Without this check, a link to 169.254.169.254
(where cloud servers keep their credentials) or to our own database would be opened
by our server, from inside our network. This attack is called SSRF.
"""

import asyncio
import ipaddress
import socket

from phishscope.detection.hosts import is_public_ip

ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})


class BlockedAddress(Exception):
    """The link leads somewhere we refuse to connect to."""


async def resolve_public(hostname: str, port: int) -> str:
    """The public IPv4 address to connect to, or an error.

    Callers must connect to the address returned here, not to the name. If they looked
    the name up again, an attacker's DNS server could give a different, private answer
    the second time.
    """
    if port not in ALLOWED_PORTS:
        raise BlockedAddress(f"port {port}")
    loop = asyncio.get_running_loop()
    # IPv4 only: our server has no IPv6 address, so an IPv6 answer would always fail.
    infos = await loop.getaddrinfo(hostname, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    addresses = [str(info[4][0]) for info in infos]
    for address in addresses:
        if not is_public_ip(ipaddress.ip_address(address)):
            raise BlockedAddress(f"{hostname} leads to {address}")
    if not addresses:
        raise OSError(f"{hostname} has no address")
    return addresses[0]
