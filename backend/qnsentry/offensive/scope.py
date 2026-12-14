"""Which lab URL may be attacked for a lab target (#101).

The gate (#100) proves that we own `domain` (lab_target + the ownership TXT record). The run
then sends real exploits to the domain's `lab_url`. If that URL could point anywhere, the
gate would protect the wrong thing: a lab target with lab_url http://some-company.example
would pass the gate and attack a third party. So the URL is checked against the domain.
"""

import ipaddress
from urllib.parse import urlsplit


def lab_url_allowed(domain_name: str, lab_url: str) -> bool:
    """True when `lab_url` is an address we may attack as part of the lab `domain_name`.

    Called when the lab URL is set and again when a run starts.
    """
    parts = urlsplit(lab_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    host = parts.hostname.lower().rstrip(".")
    domain = domain_name.lower().rstrip(".")

    # The verified domain itself or one of its subdomains: the TXT record proves we control it
    if host == domain or host.endswith("." + domain):
        return True
    # Loopback: the local lab of docker-compose.vuln.yml, bound to 127.0.0.1. Nothing that
    # leaves the machine. Private ranges (10/8, 192.168/16) are NOT allowed: on a school or
    # company network those belong to someone else.
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
