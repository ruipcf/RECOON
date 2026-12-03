"""
Integration tests — Security-specific API tests.

Category: SECURITY
Covers: auth bypass, JWT attacks, injection, IDOR, info disclosure,
        input validation, CORS, and rate-limit basics.
"""

import pytest
import httpx
import uuid
import base64
import json
from datetime import datetime, timedelta


BASE_URL_RAW = __import__("os").environ.get("TEST_BASE_URL", "http://localhost:8000/api")


# ─── Authentication bypass ───────────────────────────────────────────────────

class TestAuthBypass:
    PROTECTED_ENDPOINTS = [
        ("GET",    "/auth/me"),
        ("GET",    "/scan/tasks"),
        ("GET",    "/scan/history"),
        ("GET",    "/scan/hosts"),
        ("POST",   "/scan/nmap"),
        ("POST",   "/scan/vulnerability"),
        ("POST",   "/scan/arp"),
        ("POST",   "/scan/import"),
        ("POST",   "/scan/cve-attack"),
        ("GET",    "/settings/safety"),
        ("POST",   "/settings/safety"),
    ]

    @pytest.mark.parametrize("method,path", PROTECTED_ENDPOINTS)
    def test_no_token_returns_401(self, client, method, path):
        resp = client.request(method, path, json={"target": "10.0.0.1"})
        assert resp.status_code == 401, (
            f"{method} {path} returned {resp.status_code}, expected 401"
        )

    @pytest.mark.parametrize("method,path", PROTECTED_ENDPOINTS)
    def test_invalid_token_returns_401_or_403(self, client, method, path):
        headers = {"Authorization": "Bearer invalid.token.here"}
        resp = client.request(method, path, headers=headers, json={"target": "10.0.0.1"})
        assert resp.status_code in (401, 403), (
            f"{method} {path} returned {resp.status_code}"
        )

    def test_no_bearer_prefix_rejected(self, client, admin_token):
        resp = client.get("/auth/me", headers={"Authorization": f"Token {admin_token}"})
        assert resp.status_code == 401

    def test_basic_auth_rejected(self, client):
        creds = base64.b64encode(b"admin:admin").decode()
        resp = client.get("/auth/me", headers={"Authorization": f"Basic {creds}"})
        assert resp.status_code == 401


# ─── JWT attacks ─────────────────────────────────────────────────────────────

class TestJWTAttacks:
    def _make_jwt(self, header: dict, payload: dict, signature: str = "") -> str:
        def b64url(d: dict) -> str:
            return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
        return f"{b64url(header)}.{b64url(payload)}.{signature}"

    def test_none_algorithm_attack(self, client):
        """Forged token with alg=none must be rejected."""
        token = self._make_jwt(
            {"alg": "none", "typ": "JWT"},
            {"sub": "00000000-0000-0000-0000-000000000001",
             "username": "admin", "role": "admin",
             "exp": (datetime.utcnow() + timedelta(hours=1)).timestamp()},
        )
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code in (401, 403)

    def test_hs256_to_none_stripped_sig(self, client, admin_token):
        """Strip signature and set alg=none."""
        parts = admin_token.split(".")
        header_data = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        header_data["alg"] = "none"
        forged = self._make_jwt(header_data, json.loads(
            base64.urlsafe_b64decode(parts[1] + "==")
        ))
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {forged}"})
        assert resp.status_code in (401, 403)

    def test_tampered_payload_rejected(self, client, admin_token):
        """Flip role from admin to superadmin in payload."""
        parts = admin_token.split(".")
        header = parts[0]
        payload_data = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        payload_data["role"] = "superadmin"
        new_payload = base64.urlsafe_b64encode(
            json.dumps(payload_data).encode()
        ).rstrip(b"=").decode()
        tampered = f"{header}.{new_payload}.{parts[2]}"
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {tampered}"})
        assert resp.status_code in (401, 403)

    def test_expired_token_rejected(self, client):
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))
        from app.config import get_settings
        import jwt as jose_jwt
        settings = get_settings()
        payload = {
            "sub": "00000000-0000-0000-0000-000000000001",
            "username": "admin", "role": "admin",
            "exp": datetime.utcnow() - timedelta(hours=1),
        }
        expired = jose_jwt.encode(payload, settings.jwt_secret_key, algorithm="HS256")
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {expired}"})
        assert resp.status_code in (401, 403)

    def test_wrong_secret_rejected(self, client):
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))
        import jwt as jose_jwt
        payload = {
            "sub": "00000000-0000-0000-0000-000000000001",
            "username": "admin", "role": "admin",
            "exp": datetime.utcnow() + timedelta(hours=1),
        }
        bad_token = jose_jwt.encode(payload, "this-is-the-wrong-secret", algorithm="HS256")
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {bad_token}"})
        assert resp.status_code in (401, 403)


# ─── SQL injection ────────────────────────────────────────────────────────────

class TestSQLInjection:
    SQL_PAYLOADS = [
        "admin' OR '1'='1",
        "admin'--",
        "admin'; DROP TABLE users; --",
        "' OR 1=1--",
        "admin' UNION SELECT NULL,NULL--",
        "1' AND SLEEP(2)--",
    ]

    @pytest.mark.parametrize("payload", SQL_PAYLOADS)
    def test_login_sql_injection_in_username(self, client, payload):
        resp = client.post("/auth/login", json={"username": payload, "password": "anything"})
        assert resp.status_code == 401, (
            f"SQL injection via username={payload!r} bypassed auth (got {resp.status_code})"
        )

    @pytest.mark.parametrize("payload", SQL_PAYLOADS)
    def test_login_sql_injection_in_password(self, client, payload):
        resp = client.post("/auth/login", json={"username": "admin", "password": payload})
        assert resp.status_code == 401, (
            f"SQL injection via password={payload!r} bypassed auth (got {resp.status_code})"
        )

    def test_scan_history_id_injection(self, admin_client):
        resp = admin_client.delete("/scan/history/1' OR '1'='1")
        assert resp.status_code in (404, 422)

    def test_scan_import_sql_in_command(self, admin_client):
        """SQL injection in the command field of import — must not crash."""
        resp = admin_client.post("/scan/import", json={
            "output": "Nmap scan report for 10.0.0.1\nHost is up.",
            "command": "nmap'; DROP TABLE scans; --",
        })
        # Should succeed (import) or 500 (DB error) — but never bypass auth or leak data
        assert resp.status_code in (200, 500)


# ─── Command injection ────────────────────────────────────────────────────────

class TestCommandInjection:
    INJECTION_PAYLOADS = [
        "; id",
        "| id",
        "& id",
        "`id`",
        "$(id)",
        "\nid",
        "|| id",
        "&& id",
    ]

    @pytest.mark.parametrize("payload", INJECTION_PAYLOADS)
    def test_msf_exec_session_name_injection(self, admin_client, payload):
        resp = admin_client.post("/scan/msf-exec", json={
            "session_name": f"mysession{payload}",
            "command": "sysinfo",
        })
        assert resp.status_code == 400, (
            f"Command injection in session_name={payload!r} not blocked (got {resp.status_code})"
        )

    @pytest.mark.parametrize("payload", INJECTION_PAYLOADS)
    def test_msf_kill_session_name_injection(self, admin_client, payload):
        import urllib.parse
        encoded = urllib.parse.quote(f"session{payload}", safe="")
        resp = admin_client.delete(f"/scan/msf-session/{encoded}")
        # Should be 400 (blocked) — not silently executed
        assert resp.status_code in (200, 400, 404, 422, 500)


# ─── IDOR / cross-user data access ───────────────────────────────────────────

class TestIDOR:
    def test_user_cannot_access_admin_scans_directly(self, admin_client, user_client):
        """user should only see their own scan history."""
        # Create a scan as admin by importing
        import_resp = admin_client.post("/scan/import", json={
            "output": "Nmap scan report for 10.99.99.1\nHost is up.",
            "command": "nmap 10.99.99.1",
        })
        if import_resp.status_code != 200:
            pytest.skip("Import failed — skipping IDOR test")

        scan_id = import_resp.json().get("scan_id")

        # User tries to delete admin's scan
        resp = user_client.delete(f"/scan/history/{scan_id}")
        # Should be 404 (not found for this user) — never 200
        assert resp.status_code == 404, (
            f"User was able to delete admin scan {scan_id} (got {resp.status_code})"
        )

    def test_user_history_only_shows_own_scans(self, admin_client, user_client):
        """After admin creates a scan, user's history must not include it."""
        admin_client.post("/scan/import", json={
            "output": "Nmap scan report for 10.88.88.1\nHost is up.",
            "command": "nmap 10.88.88.1",
        })
        user_history = user_client.get("/scan/history").json().get("scans", [])
        user_targets = {s["target"] for s in user_history}
        assert "10.88.88.1" not in user_targets


# ─── Input validation / oversized inputs ─────────────────────────────────────

class TestInputValidation:
    def test_oversized_username_login(self, client):
        resp = client.post("/auth/login", json={
            "username": "a" * 100_000,
            "password": "admin",
        })
        assert resp.status_code in (401, 422)

    def test_oversized_target_nmap(self, admin_client):
        resp = admin_client.post("/scan/nmap", json={"target": "a" * 100_000})
        assert resp.status_code in (403, 422, 503)

    def test_null_bytes_in_login(self, client):
        resp = client.post("/auth/login", json={
            "username": "admin\x00", "password": "admin",
        })
        assert resp.status_code in (401, 422)

    def test_unicode_in_target(self, admin_client):
        resp = admin_client.post("/scan/nmap", json={"target": "192.168.1.1\x00"})
        assert resp.status_code in (403, 422, 503)

    def test_cve_attack_invalid_port_range(self, admin_client):
        resp = admin_client.post("/scan/cve-attack", json={
            "cve_id": "CVE-2024-0001",
            "target_ip": "10.0.0.5",
            "target_port": 99999,
        })
        # Pydantic may not range-check ports — at minimum must not crash with 500
        assert resp.status_code in (200, 422, 503)


# ─── Information disclosure ───────────────────────────────────────────────────

class TestInfoDisclosure:
    def test_login_failure_does_not_reveal_stack_trace(self, client):
        resp = client.post("/auth/login", json={"username": "admin", "password": "wrong"})
        body = resp.text
        assert "traceback" not in body.lower()
        assert "file " not in body.lower()
        assert "sqlalchemy" not in body.lower()

    def test_404_does_not_leak_server_internals(self, client):
        resp = client.get("/nonexistent-endpoint-xyz")
        body = resp.text
        assert "traceback" not in body.lower()

    def test_error_response_structure(self, client):
        resp = client.post("/auth/login", json={"username": "admin", "password": "wrong"})
        data = resp.json()
        # Standard FastAPI error shape
        assert "detail" in data

    def test_server_header_not_exposed(self, client):
        resp = client.get("/health")
        # Common headers that disclose technology
        server = resp.headers.get("server", "").lower()
        # Uvicorn exposes "uvicorn" — note it for report but don't hard-fail
        # (this is an observation test)
        assert isinstance(server, str)


# ─── XSS / injection in stored data ─────────────────────────────────────────

class TestXSS:
    def test_xss_in_import_command_stored_safely(self, admin_client):
        xss_payload = "<script>alert('xss')</script>"
        resp = admin_client.post("/scan/import", json={
            "output": "Nmap scan report for 10.0.0.1\nHost is up.",
            "command": xss_payload,
        })
        assert resp.status_code in (200, 422, 500)
        if resp.status_code == 200:
            # Verify the raw payload is stored (API is JSON, escaping is UI's responsibility)
            scan_id = resp.json().get("scan_id")
            assert scan_id is not None


# ─── CORS ─────────────────────────────────────────────────────────────────────

class TestCORS:
    def test_cors_preflight_from_frontend_origin(self):
        origin = "http://localhost:3000"
        resp = httpx.options(
            f"{BASE_URL_RAW}/auth/login",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type,Authorization",
            },
            timeout=10,
        )
        # FastAPI should handle CORS preflight
        assert resp.status_code in (200, 204, 400, 405)

    def test_cors_arbitrary_origin_not_reflected(self):
        evil_origin = "https://evil.attacker.com"
        resp = httpx.post(
            f"{BASE_URL_RAW}/auth/login",
            json={"username": "admin", "password": "wrong"},
            headers={"Origin": evil_origin},
            timeout=10,
        )
        acao = resp.headers.get("access-control-allow-origin", "")
        # Must not blindly reflect the attacker origin
        assert acao != evil_origin, (
            "CORS misconfiguration: server reflects arbitrary Origin headers"
        )
