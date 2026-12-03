"""
Integration tests — Authentication API.

Category: AUTH
Covers: login success/failure, JWT validation, /me endpoint, edge cases.
"""

import pytest
import httpx
from datetime import datetime, timedelta
import jwt

from .conftest import BASE_URL, ADMIN_CREDS, USER_CREDS


class TestLoginSuccess:
    def test_admin_login_returns_200(self, client):
        resp = client.post("/auth/login", json=ADMIN_CREDS)
        assert resp.status_code == 200

    def test_user_login_returns_200(self, client):
        resp = client.post("/auth/login", json=USER_CREDS)
        assert resp.status_code == 200

    def test_response_contains_access_token(self, client):
        resp = client.post("/auth/login", json=ADMIN_CREDS)
        data = resp.json()
        assert "access_token" in data
        assert len(data["access_token"]) > 20

    def test_response_token_type_is_bearer(self, client):
        resp = client.post("/auth/login", json=ADMIN_CREDS)
        assert resp.json()["token_type"] == "bearer"

    def test_response_contains_username(self, client):
        resp = client.post("/auth/login", json=ADMIN_CREDS)
        assert resp.json()["username"] == "admin"

    def test_response_contains_role(self, client):
        resp = client.post("/auth/login", json=ADMIN_CREDS)
        assert resp.json()["role"] == "admin"

    def test_response_contains_user_id(self, client):
        resp = client.post("/auth/login", json=ADMIN_CREDS)
        assert "user_id" in resp.json()

    def test_user_role_is_user(self, client):
        resp = client.post("/auth/login", json=USER_CREDS)
        assert resp.json()["role"] == "user"


class TestLoginFailure:
    def test_wrong_password_returns_401(self, client):
        resp = client.post("/auth/login", json={"username": "admin", "password": "wrong"})
        assert resp.status_code == 401

    def test_wrong_username_returns_401(self, client):
        resp = client.post("/auth/login", json={"username": "nonexistent", "password": "admin"})
        assert resp.status_code == 401

    def test_empty_password_returns_401_or_422(self, client):
        resp = client.post("/auth/login", json={"username": "admin", "password": ""})
        assert resp.status_code in (401, 422)

    def test_empty_username_returns_401_or_422(self, client):
        resp = client.post("/auth/login", json={"username": "", "password": "admin"})
        assert resp.status_code in (401, 422)

    def test_missing_body_returns_422(self, client):
        resp = client.post("/auth/login")
        assert resp.status_code == 422

    def test_wrong_password_does_not_leak_token(self, client):
        resp = client.post("/auth/login", json={"username": "admin", "password": "wrong"})
        assert "access_token" not in resp.json()

    def test_wrong_password_error_message(self, client):
        resp = client.post("/auth/login", json={"username": "admin", "password": "wrong"})
        detail = resp.json().get("detail", "")
        assert "invalid" in detail.lower() or "unauthorized" in detail.lower()


class TestGetMe:
    def test_valid_token_returns_200(self, admin_client):
        resp = admin_client.get("/auth/me")
        assert resp.status_code == 200

    def test_returns_correct_username(self, admin_client):
        resp = admin_client.get("/auth/me")
        assert resp.json()["username"] == "admin"

    def test_returns_role(self, admin_client):
        resp = admin_client.get("/auth/me")
        assert "role" in resp.json()

    def test_returns_user_id(self, admin_client):
        resp = admin_client.get("/auth/me")
        assert "user_id" in resp.json()

    def test_no_token_returns_401(self, client):
        resp = client.get("/auth/me")
        assert resp.status_code == 401

    def test_malformed_token_returns_403_or_401(self, client):
        resp = client.get("/auth/me", headers={"Authorization": "Bearer notavalidtoken"})
        assert resp.status_code in (401, 403)

    def test_bearer_prefix_required(self, client, admin_token):
        resp = client.get("/auth/me", headers={"Authorization": admin_token})
        assert resp.status_code == 401

    def test_expired_token_returns_401(self, client):
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))
        from app.config import get_settings
        settings = get_settings()
        payload = {
            "sub": "00000000-0000-0000-0000-000000000000",
            "username": "admin",
            "role": "admin",
            "exp": datetime.utcnow() - timedelta(seconds=10),
        }
        expired = jwt.encode(payload, settings.jwt_secret_key, algorithm="HS256")
        resp = client.get("/auth/me", headers={"Authorization": f"Bearer {expired}"})
        assert resp.status_code in (401, 403)

    def test_user_client_me(self, user_client):
        resp = user_client.get("/auth/me")
        assert resp.status_code == 200
        assert resp.json()["username"] == "user"
