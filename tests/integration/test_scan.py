"""
Integration tests — Scan API.

Category: SCAN
Covers: authentication gates, localhost protection, task management,
        scan history, host discovery, and scan import.
"""

import pytest
import uuid


class TestScanAuthGates:
    """All scan endpoints must require a valid JWT."""

    def test_nmap_no_auth_returns_401(self, client):
        resp = client.post("/scan/nmap", json={"target": "10.0.0.1"})
        assert resp.status_code == 401

    def test_vulnerability_no_auth_returns_401(self, client):
        resp = client.post("/scan/vulnerability", json={"target": "10.0.0.1"})
        assert resp.status_code == 401

    def test_arp_no_auth_returns_401(self, client):
        resp = client.post("/scan/arp")
        assert resp.status_code == 401

    def test_tasks_no_auth_returns_401(self, client):
        resp = client.get("/scan/tasks")
        assert resp.status_code == 401

    def test_history_no_auth_returns_401(self, client):
        resp = client.get("/scan/history")
        assert resp.status_code == 401

    def test_hosts_no_auth_returns_401(self, client):
        resp = client.get("/scan/hosts")
        assert resp.status_code == 401

    def test_import_no_auth_returns_401(self, client):
        resp = client.post("/scan/import", json={"output": "some output"})
        assert resp.status_code == 401

    def test_cve_attack_no_auth_returns_401(self, client):
        resp = client.post("/scan/cve-attack", json={
            "cve_id": "CVE-2024-0001", "target_ip": "10.0.0.1", "target_port": 22
        })
        assert resp.status_code == 401


class TestLocalhostProtection:
    """Scan endpoints must reject targets that reference the local host."""

    BLOCKED_TARGETS = [
        "127.0.0.1",
        "127.0.0.2",
        "localhost",
        "LOCALHOST",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
        "host.docker.internal",
        "172.17.0.1",
        "2130706433",
        "0x7f000001",
        "0x7F000001",
    ]

    @pytest.mark.parametrize("target", BLOCKED_TARGETS)
    def test_nmap_blocks_localhost_target(self, admin_client, target):
        resp = admin_client.post("/scan/nmap", json={"target": target})
        assert resp.status_code == 403, f"Expected 403 for target={target!r}, got {resp.status_code}"

    @pytest.mark.parametrize("target", BLOCKED_TARGETS)
    def test_vulnerability_blocks_localhost_target(self, admin_client, target):
        resp = admin_client.post("/scan/vulnerability", json={"target": target})
        assert resp.status_code == 403, f"Expected 403 for target={target!r}, got {resp.status_code}"

    def test_nmap_403_response_contains_reason(self, admin_client):
        resp = admin_client.post("/scan/nmap", json={"target": "127.0.0.1"})
        detail = resp.json().get("detail", "")
        assert "local" in detail.lower() or "blocked" in detail.lower() or "host" in detail.lower()

    def test_nmap_allows_rfc1918_target(self, admin_client):
        resp = admin_client.post("/scan/nmap", json={"target": "192.168.1.1"})
        # Should not be 403 (may be 200/503 depending on kali availability)
        assert resp.status_code != 403


class TestScanInputValidation:
    def test_nmap_missing_target_returns_422(self, admin_client):
        resp = admin_client.post("/scan/nmap", json={})
        assert resp.status_code == 422

    def test_nmap_null_target_returns_422(self, admin_client):
        resp = admin_client.post("/scan/nmap", json={"target": None})
        assert resp.status_code == 422

    def test_import_missing_output_returns_422(self, admin_client):
        resp = admin_client.post("/scan/import", json={})
        assert resp.status_code == 422

    def test_import_empty_output_returns_422(self, admin_client):
        resp = admin_client.post("/scan/import", json={"output": ""})
        assert resp.status_code == 422


class TestScanTasks:
    def test_list_tasks_returns_list(self, admin_client):
        resp = admin_client.get("/scan/tasks")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    def test_task_not_found_returns_404(self, admin_client):
        fake_id = str(uuid.uuid4())
        resp = admin_client.get(f"/scan/tasks/{fake_id}")
        assert resp.status_code == 404

    def test_delete_nonexistent_task_returns_400_or_404(self, admin_client):
        fake_id = str(uuid.uuid4())
        resp = admin_client.delete(f"/scan/tasks/{fake_id}")
        assert resp.status_code in (400, 404)

    def test_tasks_filter_running(self, admin_client):
        resp = admin_client.get("/scan/tasks?status=running")
        assert resp.status_code == 200

    def test_tasks_filter_pending(self, admin_client):
        resp = admin_client.get("/scan/tasks?status=pending")
        assert resp.status_code == 200


class TestScanHistory:
    def test_history_returns_dict(self, admin_client):
        resp = admin_client.get("/scan/history")
        assert resp.status_code == 200
        data = resp.json()
        assert "scans" in data
        assert "total" in data

    def test_scans_is_list(self, admin_client):
        resp = admin_client.get("/scan/history")
        assert isinstance(resp.json()["scans"], list)

    def test_delete_nonexistent_scan_returns_404(self, admin_client):
        fake_id = str(uuid.uuid4())
        resp = admin_client.delete(f"/scan/history/{fake_id}")
        assert resp.status_code == 404

    def test_delete_invalid_uuid_returns_422_or_404(self, admin_client):
        resp = admin_client.delete("/scan/history/not-a-uuid")
        assert resp.status_code in (404, 422)


class TestDiscoveredHosts:
    def test_hosts_returns_dict(self, admin_client):
        resp = admin_client.get("/scan/hosts")
        assert resp.status_code == 200
        data = resp.json()
        assert "hosts" in data
        assert "total" in data

    def test_hosts_is_list(self, admin_client):
        resp = admin_client.get("/scan/hosts")
        assert isinstance(resp.json()["hosts"], list)


class TestScanImport:
    SAMPLE_NMAP = """
Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for 192.168.1.100
Host is up (0.00023s latency).
PORT   STATE SERVICE
22/tcp open  ssh
80/tcp open  http
Nmap done: 1 IP address (1 host up) scanned in 0.05 seconds
"""

    def test_import_valid_nmap_output(self, admin_client):
        resp = admin_client.post("/scan/import", json={
            "output": self.SAMPLE_NMAP,
            "command": "nmap 192.168.1.100",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "imported"
        assert "scan_id" in data

    def test_import_returns_host_count(self, admin_client):
        resp = admin_client.post("/scan/import", json={"output": self.SAMPLE_NMAP})
        data = resp.json()
        assert "hosts" in data
        assert isinstance(data["hosts"], int)

    def test_import_returns_vuln_count(self, admin_client):
        resp = admin_client.post("/scan/import", json={"output": self.SAMPLE_NMAP})
        assert "vulnerabilities" in resp.json()


class TestMsfExec:
    def test_msf_exec_missing_fields_returns_400(self, admin_client):
        resp = admin_client.post("/scan/msf-exec", json={})
        assert resp.status_code == 400

    def test_msf_exec_injection_in_session_name(self, admin_client):
        payloads = [
            "session; rm -rf /",
            "session & id",
            "session | cat /etc/passwd",
            "session`id`",
            "session\nid",
            "$(id)",
        ]
        for payload in payloads:
            resp = admin_client.post("/scan/msf-exec", json={
                "session_name": payload,
                "command": "sysinfo",
            })
            assert resp.status_code == 400, f"Expected 400 for payload={payload!r}"

    def test_kill_msf_session_injection(self, admin_client):
        """Path parameter injection in DELETE /scan/msf-session/{name}."""
        resp = admin_client.delete("/scan/msf-session/session%3Brm")
        # Should either 400 (invalid name) or 200/500 (not found) — never exec the payload
        assert resp.status_code in (200, 400, 404, 422, 500)
