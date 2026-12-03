"""
Integration tests — Health endpoints.

Category: HEALTH
"""

import pytest


class TestHealth:
    def test_health_endpoint_returns_200(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200

    def test_health_returns_status_field(self, client):
        resp = client.get("/health")
        assert "status" in resp.json()

    def test_health_status_is_string(self, client):
        resp = client.get("/health")
        assert isinstance(resp.json()["status"], str)

    def test_health_no_auth_required(self, client):
        # Health must be accessible without auth (for load balancers / k8s probes)
        resp = client.get("/health")
        assert resp.status_code != 401
        assert resp.status_code != 403

    def test_health_detailed(self, client):
        resp = client.get("/health/detailed")
        # May return 200 or 404 depending on implementation
        assert resp.status_code in (200, 404)

    def test_kali_status_endpoint(self, client):
        resp = client.get("/scan/kali-status")
        assert resp.status_code == 200
        data = resp.json()
        assert "ready" in data
        assert isinstance(data["ready"], bool)
