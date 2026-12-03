"""
Shared fixtures for integration tests.

Requires the backend to be running (docker-compose or local).
Set TEST_BASE_URL env var to override default http://localhost:8000/api
"""

import os
import pytest
import httpx

BASE_URL = os.environ.get("TEST_BASE_URL", "http://localhost:8000/api")

ADMIN_CREDS = {"username": "admin", "password": "admin"}
USER_CREDS = {"username": "user", "password": "user"}


def _login(creds: dict) -> dict:
    resp = httpx.post(f"{BASE_URL}/auth/login", json=creds, timeout=10)
    resp.raise_for_status()
    return resp.json()


@pytest.fixture(scope="session")
def base_url() -> str:
    return BASE_URL


@pytest.fixture(scope="session")
def admin_token() -> str:
    data = _login(ADMIN_CREDS)
    return data["access_token"]


@pytest.fixture(scope="session")
def user_token() -> str:
    data = _login(USER_CREDS)
    return data["access_token"]


@pytest.fixture(scope="session")
def admin_headers(admin_token) -> dict:
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture(scope="session")
def user_headers(user_token) -> dict:
    return {"Authorization": f"Bearer {user_token}"}


@pytest.fixture(scope="session")
def client() -> httpx.Client:
    with httpx.Client(base_url=BASE_URL, timeout=15) as c:
        yield c


@pytest.fixture(scope="session")
def admin_client(admin_token) -> httpx.Client:
    with httpx.Client(
        base_url=BASE_URL,
        headers={"Authorization": f"Bearer {admin_token}"},
        timeout=15,
    ) as c:
        yield c


@pytest.fixture(scope="session")
def user_client(user_token) -> httpx.Client:
    with httpx.Client(
        base_url=BASE_URL,
        headers={"Authorization": f"Bearer {user_token}"},
        timeout=15,
    ) as c:
        yield c
