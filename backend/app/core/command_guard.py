"""
Command safety guard — prevents offensive actions against the local host.

Blocks any command or target that references:
  - IPv4 loopback:        127.0.0.0/8  (all 127.x.x.x)
  - IPv6 loopback:        ::1  /  ::ffff:127.x.x.x
  - 'localhost' hostname
  - INADDR_ANY:           0.0.0.0
  - Docker host alias:    host.docker.internal
  - Docker bridge gateway: 172.17.0.1
  - Decimal/hex encoding of 127.0.0.1: 2130706433 / 0x7f000001

Applied to:
  - POST /vms/cmd               (raw user terminal in Kali)
  - LabAgent                    (LLM-generated commands)
  - POST /scan/nmap             (scan target field)
  - POST /scan/vulnerability    (scan target field)
"""

import re
from typing import Tuple

# Toggle — when False, is_targeting_host() always returns (False, "")
_localhost_protection_enabled: bool = True


def set_localhost_protection(enabled: bool) -> None:
    global _localhost_protection_enabled
    _localhost_protection_enabled = enabled


def get_localhost_protection() -> bool:
    return _localhost_protection_enabled


_BLOCKED_PATTERNS = [
    r"\b127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",   # 127.x.x.x  (entire /8 loopback range)
    r"\blocalhost\b",                           # hostname
    r"(?<![:\w])::1(?![:\w])",                   # IPv6 loopback
    r"\b0\.0\.0\.0\b",                          # INADDR_ANY
    r"\bhost\.docker\.internal\b",              # Docker host alias
    r"\b172\.17\.0\.1\b",                       # Default Docker bridge gateway (host IP inside containers)
    r"\b2130706433\b",                          # 127.0.0.1 in decimal
    r"0x7[fF]0+1\b",                            # 0x7f000001 hex
    r"\b::ffff:127\.\d+\.\d+\.\d+\b",          # IPv6-mapped loopback
]

_GUARD_PATTERN = re.compile("|".join(_BLOCKED_PATTERNS), re.IGNORECASE)


def is_targeting_host(text: str) -> Tuple[bool, str]:
    """
    Check whether a command string or scan target references the local host.

    Returns:
        (blocked, reason)
        blocked=True  →  execution must be denied.
        reason        →  human-readable explanation to return to the caller.
    """
    if not _localhost_protection_enabled:
        return False, ""
    match = _GUARD_PATTERN.search(text)
    if match:
        return True, (
            f"Blocked: target '{match.group()}' refers to the local host. "
            "Offensive actions against localhost/host machine are not permitted."
        )
    return False, ""
