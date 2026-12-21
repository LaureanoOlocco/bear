"""Configuration shared by the backend and the MCP transport."""

import ipaddress
import os
import re


def command_timeout() -> int:
    """Only the backend chooses the default process execution budget."""
    seconds = int(os.environ.get("BEAR_TIMEOUT", "300"))
    if not 1 <= seconds <= 86400:
        raise ValueError("BEAR_TIMEOUT must be between 1 and 86400 seconds")
    return seconds


def api_token() -> str:
    token = os.environ.get("BEAR_API_TOKEN", "")
    if token and not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise ValueError("BEAR_API_TOKEN must be a valid nonempty Bearer token")
    return token


def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def local_authority(authority: str) -> bool:
    """Accept a single local Host header, including bracketed IPv6 and a port."""
    match = re.fullmatch(r"(?:\[([0-9a-fA-F:]+)\]|([a-zA-Z0-9.]+))(?::([0-9]{1,5}))?", authority)
    if not match:
        return False
    ipv6, host, port = match.groups()
    return (port is None or int(port) <= 65535) and is_loopback(ipv6 or host)
