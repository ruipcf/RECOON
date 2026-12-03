"""
Unit tests for the command_guard module.

Tests all blocked patterns, legitimate IPs, and the protection toggle.
No running server or DB needed.
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

import pytest
from app.core.command_guard import is_targeting_host, set_localhost_protection, get_localhost_protection


@pytest.fixture(autouse=True)
def reset_protection():
    """Always restore localhost protection after each test."""
    original = get_localhost_protection()
    yield
    set_localhost_protection(original)


# ─── Blocked targets ─────────────────────────────────────────────────────────

class TestBlockedIPv4Loopback:
    def test_127_0_0_1(self):
        blocked, reason = is_targeting_host("127.0.0.1")
        assert blocked
        assert "127.0.0.1" in reason

    def test_127_0_0_2(self):
        blocked, _ = is_targeting_host("127.0.0.2")
        assert blocked

    def test_127_255_255_255(self):
        blocked, _ = is_targeting_host("127.255.255.255")
        assert blocked

    def test_127_0_0_1_in_nmap_command(self):
        blocked, _ = is_targeting_host("nmap -sV 127.0.0.1 -p 22")
        assert blocked

    def test_127_0_0_1_cidr(self):
        blocked, _ = is_targeting_host("127.0.0.0/8")
        assert blocked


class TestBlockedLocalhostHostname:
    def test_plain_localhost(self):
        blocked, reason = is_targeting_host("localhost")
        assert blocked
        assert "localhost" in reason

    def test_localhost_uppercase(self):
        blocked, _ = is_targeting_host("LOCALHOST")
        assert blocked

    def test_localhost_mixed_case(self):
        blocked, _ = is_targeting_host("LocalHost")
        assert blocked

    def test_localhost_in_url(self):
        blocked, _ = is_targeting_host("http://localhost:8080/admin")
        assert blocked


class TestBlockedIPv6Loopback:
    def test_ipv6_loopback(self):
        blocked, _ = is_targeting_host("::1")
        assert blocked

    def test_ipv6_mapped_loopback(self):
        blocked, _ = is_targeting_host("::ffff:127.0.0.1")
        assert blocked

    def test_ipv6_mapped_loopback_variant(self):
        blocked, _ = is_targeting_host("::ffff:127.1.2.3")
        assert blocked


class TestBlockedSpecialAddresses:
    def test_inaddr_any(self):
        blocked, _ = is_targeting_host("0.0.0.0")
        assert blocked

    def test_docker_internal(self):
        blocked, _ = is_targeting_host("host.docker.internal")
        assert blocked

    def test_docker_bridge_gateway(self):
        blocked, _ = is_targeting_host("172.17.0.1")
        assert blocked


class TestBlockedEncodedAddresses:
    def test_decimal_encoding(self):
        # 127.0.0.1 = 2130706433
        blocked, _ = is_targeting_host("2130706433")
        assert blocked

    def test_hex_encoding_lowercase(self):
        # 0x7f000001
        blocked, _ = is_targeting_host("0x7f000001")
        assert blocked

    def test_hex_encoding_uppercase(self):
        blocked, _ = is_targeting_host("0x7F000001")
        assert blocked


# ─── Allowed targets ─────────────────────────────────────────────────────────

class TestAllowedTargets:
    def test_rfc1918_192(self):
        blocked, _ = is_targeting_host("192.168.1.1")
        assert not blocked

    def test_rfc1918_10(self):
        blocked, _ = is_targeting_host("10.0.0.1")
        assert not blocked

    def test_rfc1918_172_16(self):
        blocked, _ = is_targeting_host("172.16.0.1")
        assert not blocked

    def test_rfc1918_172_31(self):
        blocked, _ = is_targeting_host("172.31.255.254")
        assert not blocked

    def test_public_ip(self):
        blocked, _ = is_targeting_host("8.8.8.8")
        assert not blocked

    def test_docker_network(self):
        # 172.20.x.x is the compose network — should be scannable
        blocked, _ = is_targeting_host("172.20.0.5")
        assert not blocked

    def test_hostname_not_localhost(self):
        blocked, _ = is_targeting_host("example.com")
        assert not blocked

    def test_cidr_192_168(self):
        blocked, _ = is_targeting_host("192.168.0.0/24")
        assert not blocked

    def test_empty_string(self):
        blocked, _ = is_targeting_host("")
        assert not blocked


# ─── Protection toggle ────────────────────────────────────────────────────────

class TestProtectionToggle:
    def test_disabled_allows_localhost(self):
        set_localhost_protection(False)
        blocked, _ = is_targeting_host("127.0.0.1")
        assert not blocked

    def test_disabled_allows_loopback_hostname(self):
        set_localhost_protection(False)
        blocked, _ = is_targeting_host("localhost")
        assert not blocked

    def test_re_enable_blocks_again(self):
        set_localhost_protection(False)
        set_localhost_protection(True)
        blocked, _ = is_targeting_host("127.0.0.1")
        assert blocked

    def test_get_protection_state(self):
        set_localhost_protection(True)
        assert get_localhost_protection() is True
        set_localhost_protection(False)
        assert get_localhost_protection() is False
