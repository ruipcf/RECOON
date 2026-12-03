"""
Unit tests for Pydantic schema validation.
Verifies that models accept valid data and reject invalid/malicious inputs.
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

import pytest
from pydantic import ValidationError

from app.models.schemas import (
    ScanRequest,
    CveAttackRequest,
    VMCreateRequest,
    CMDRequest,
    SafetySettings,
    ToolExecuteRequest,
)


# ─── ScanRequest ──────────────────────────────────────────────────────────────

class TestScanRequest:
    def test_valid_ip(self):
        r = ScanRequest(target="192.168.1.1")
        assert r.target == "192.168.1.1"

    def test_valid_cidr(self):
        r = ScanRequest(target="10.0.0.0/24")
        assert r.target == "10.0.0.0/24"

    def test_valid_hostname(self):
        r = ScanRequest(target="example.com")
        assert r.target == "example.com"

    def test_options_optional(self):
        r = ScanRequest(target="10.0.0.1")
        assert r.options is None

    def test_options_with_flags(self):
        r = ScanRequest(target="10.0.0.1", options="-sV -p 1-1024")
        assert r.options == "-sV -p 1-1024"

    def test_missing_target_raises(self):
        with pytest.raises(ValidationError):
            ScanRequest()

    def test_none_target_raises(self):
        with pytest.raises(ValidationError):
            ScanRequest(target=None)


# ─── CveAttackRequest ─────────────────────────────────────────────────────────

class TestCveAttackRequest:
    def test_valid_request(self):
        r = CveAttackRequest(
            cve_id="CVE-2024-6387",
            target_ip="10.0.0.5",
            target_port=22,
            cvss_score=9.8,
        )
        assert r.cve_id == "CVE-2024-6387"
        assert r.target_port == 22

    def test_missing_cve_id_raises(self):
        with pytest.raises(ValidationError):
            CveAttackRequest(target_ip="10.0.0.5", target_port=22)

    def test_missing_target_ip_raises(self):
        with pytest.raises(ValidationError):
            CveAttackRequest(cve_id="CVE-2024-0001", target_port=22)

    def test_missing_target_port_raises(self):
        with pytest.raises(ValidationError):
            CveAttackRequest(cve_id="CVE-2024-0001", target_ip="10.0.0.5")

    def test_cvss_defaults_to_zero(self):
        r = CveAttackRequest(cve_id="CVE-2024-0001", target_ip="10.0.0.5", target_port=80)
        assert r.cvss_score == 0.0

    def test_module_optional(self):
        r = CveAttackRequest(cve_id="CVE-2024-0001", target_ip="10.0.0.5", target_port=80)
        assert r.module is None


# ─── VMCreateRequest ──────────────────────────────────────────────────────────

class TestVMCreateRequest:
    def test_valid_request(self):
        r = VMCreateRequest(name="test-vm", base_image="ubuntu:22.04")
        assert r.name == "test-vm"

    def test_empty_name_raises(self):
        with pytest.raises(ValidationError):
            VMCreateRequest(name="", base_image="ubuntu:22.04")

    def test_missing_name_raises(self):
        with pytest.raises(ValidationError):
            VMCreateRequest(base_image="ubuntu:22.04")

    def test_defaults_empty_lists(self):
        r = VMCreateRequest(name="vm", base_image="img")
        assert r.services == []
        assert r.ports == []
        assert r.vulnerabilities == []


# ─── CMDRequest ───────────────────────────────────────────────────────────────

class TestCMDRequest:
    def test_valid_command(self):
        r = CMDRequest(command="ls -la")
        assert r.command == "ls -la"

    def test_empty_command_raises(self):
        with pytest.raises(ValidationError):
            CMDRequest(command="")

    def test_missing_command_raises(self):
        with pytest.raises(ValidationError):
            CMDRequest()

    def test_long_command_accepted(self):
        r = CMDRequest(command="a" * 5000)
        assert len(r.command) == 5000


# ─── SafetySettings ───────────────────────────────────────────────────────────

class TestSafetySettings:
    def test_enable(self):
        s = SafetySettings(localhost_protection=True)
        assert s.localhost_protection is True

    def test_disable(self):
        s = SafetySettings(localhost_protection=False)
        assert s.localhost_protection is False

    def test_missing_field_raises(self):
        with pytest.raises(ValidationError):
            SafetySettings()

    def test_non_bool_coerced(self):
        # Pydantic coerces truthy values
        s = SafetySettings(localhost_protection=1)
        assert s.localhost_protection is True


# ─── ToolExecuteRequest ───────────────────────────────────────────────────────

class TestToolExecuteRequest:
    def test_valid_request(self):
        r = ToolExecuteRequest(tool_name="nmap_scan", params={"target": "10.0.0.1"})
        assert r.tool_name == "nmap_scan"

    def test_params_default_empty(self):
        r = ToolExecuteRequest(tool_name="nmap_scan")
        assert r.params == {}

    def test_missing_tool_name_raises(self):
        with pytest.raises(ValidationError):
            ToolExecuteRequest()
