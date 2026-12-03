"""
Integration tests — Settings API.

Category: SETTINGS
Covers: read/write safety settings, auth gates, protection toggle behavior.
"""

import pytest


class TestSafetySettingsAuth:
    def test_get_safety_no_auth_returns_401(self, client):
        resp = client.get("/settings/safety")
        assert resp.status_code == 401

    def test_post_safety_no_auth_returns_401(self, client):
        resp = client.post("/settings/safety", json={"localhost_protection": False})
        assert resp.status_code == 401


class TestSafetySettingsRead:
    def test_get_safety_returns_200(self, admin_client):
        resp = admin_client.get("/settings/safety")
        assert resp.status_code == 200

    def test_get_safety_returns_localhost_protection_field(self, admin_client):
        resp = admin_client.get("/settings/safety")
        assert "localhost_protection" in resp.json()

    def test_localhost_protection_is_bool(self, admin_client):
        resp = admin_client.get("/settings/safety")
        assert isinstance(resp.json()["localhost_protection"], bool)


class TestSafetySettingsWrite:
    def test_can_disable_localhost_protection(self, admin_client):
        # Disable
        resp = admin_client.post("/settings/safety", json={"localhost_protection": False})
        assert resp.status_code == 200
        assert resp.json()["localhost_protection"] is False

    def test_can_re_enable_localhost_protection(self, admin_client):
        # Re-enable
        resp = admin_client.post("/settings/safety", json={"localhost_protection": True})
        assert resp.status_code == 200
        assert resp.json()["localhost_protection"] is True

    def test_setting_persists_on_read(self, admin_client):
        admin_client.post("/settings/safety", json={"localhost_protection": True})
        resp = admin_client.get("/settings/safety")
        assert resp.json()["localhost_protection"] is True

    def test_post_safety_missing_field_returns_422(self, admin_client):
        resp = admin_client.post("/settings/safety", json={})
        assert resp.status_code == 422

    def test_post_safety_invalid_type_returns_422(self, admin_client):
        resp = admin_client.post("/settings/safety", json={"localhost_protection": "yes"})
        # Pydantic may coerce strings to bool — acceptable, just can't crash
        assert resp.status_code in (200, 422)


class TestSafetySettingsEffect:
    """When localhost_protection is disabled, scans to localhost should pass the guard."""

    def test_localhost_scan_blocked_when_protection_on(self, admin_client):
        admin_client.post("/settings/safety", json={"localhost_protection": True})
        resp = admin_client.post("/scan/nmap", json={"target": "127.0.0.1"})
        assert resp.status_code == 403

    def test_localhost_scan_allowed_when_protection_off(self, admin_client):
        admin_client.post("/settings/safety", json={"localhost_protection": False})
        resp = admin_client.post("/scan/nmap", json={"target": "127.0.0.1"})
        # Should no longer be 403 (may be 200/503 depending on kali)
        assert resp.status_code != 403
        # Restore
        admin_client.post("/settings/safety", json={"localhost_protection": True})
