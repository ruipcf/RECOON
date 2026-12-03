"""
Unit tests for auth utility functions: JWT creation/validation, password hashing.
No running server or DB needed.
"""

import sys
import os
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "backend"))

import pytest
from datetime import datetime, timedelta
import jwt
from jwt import InvalidTokenError
from fastapi import HTTPException

from app.core.auth import (
    hash_password,
    verify_password,
    create_access_token,
    decode_token,
)
from app.config import get_settings

settings = get_settings()


# ─── Password hashing ─────────────────────────────────────────────────────────

class TestPasswordHashing:
    def test_hash_is_not_plaintext(self):
        hashed = hash_password("mysecretpassword")
        assert hashed != "mysecretpassword"

    def test_verify_correct_password(self):
        hashed = hash_password("correct_horse_battery_staple")
        assert verify_password("correct_horse_battery_staple", hashed) is True

    def test_verify_wrong_password(self):
        hashed = hash_password("correct")
        assert verify_password("wrong", hashed) is False

    def test_hash_uses_bcrypt(self):
        hashed = hash_password("test")
        assert hashed.startswith("$2")  # bcrypt prefix

    def test_same_password_different_hashes(self):
        # bcrypt uses salts — two hashes of the same password must differ
        h1 = hash_password("same")
        h2 = hash_password("same")
        assert h1 != h2

    def test_empty_password_hash(self):
        hashed = hash_password("")
        assert verify_password("", hashed) is True
        assert verify_password("notempty", hashed) is False


# ─── JWT creation ─────────────────────────────────────────────────────────────

class TestJWTCreation:
    def test_token_is_string(self):
        token = create_access_token("user-id-123", "admin", "admin")
        assert isinstance(token, str)

    def test_token_has_three_parts(self):
        token = create_access_token("user-id-123", "admin", "admin")
        assert len(token.split(".")) == 3

    def test_token_payload_contains_sub(self):
        token = create_access_token("abc-123", "admin", "admin")
        payload = decode_token(token)
        assert payload["sub"] == "abc-123"

    def test_token_payload_contains_username(self):
        token = create_access_token("abc-123", "testuser", "user")
        payload = decode_token(token)
        assert payload["username"] == "testuser"

    def test_token_payload_contains_role(self):
        token = create_access_token("abc-123", "admin", "admin")
        payload = decode_token(token)
        assert payload["role"] == "admin"

    def test_token_payload_contains_exp(self):
        token = create_access_token("abc-123", "admin", "admin")
        payload = decode_token(token)
        assert "exp" in payload

    def test_token_expiry_is_future(self):
        token = create_access_token("abc-123", "admin", "admin")
        payload = decode_token(token)
        assert payload["exp"] > time.time()


# ─── JWT validation ────────────────────────────────────────────────────────────

class TestJWTValidation:
    def test_valid_token_decoded(self):
        token = create_access_token("user-1", "admin", "admin")
        payload = decode_token(token)
        assert payload["sub"] == "user-1"

    def test_tampered_signature_raises_401(self):
        token = create_access_token("user-1", "admin", "admin")
        parts = token.split(".")
        tampered = parts[0] + "." + parts[1] + ".invalidsignature"
        with pytest.raises(HTTPException) as exc_info:
            decode_token(tampered)
        assert exc_info.value.status_code == 401

    def test_wrong_secret_raises_401(self):
        # Sign a token with a different secret
        payload = {"sub": "user-1", "username": "admin", "role": "admin",
                   "exp": datetime.utcnow() + timedelta(hours=1)}
        bad_token = jwt.encode(payload, "wrong-secret", algorithm="HS256")
        with pytest.raises(HTTPException) as exc_info:
            decode_token(bad_token)
        assert exc_info.value.status_code == 401

    def test_expired_token_raises_401(self):
        payload = {"sub": "user-1", "username": "admin", "role": "admin",
                   "exp": datetime.utcnow() - timedelta(seconds=1)}
        expired_token = jwt.encode(payload, settings.jwt_secret_key, algorithm="HS256")
        with pytest.raises(HTTPException) as exc_info:
            decode_token(expired_token)
        assert exc_info.value.status_code == 401

    def test_none_algorithm_rejected(self):
        # Algorithm confusion: try 'none' alg attack
        import base64 as _b64, json as _json, time as _time
        header = {"alg": "none", "typ": "JWT"}
        payload = {"sub": "user-1", "username": "admin", "role": "admin",
                   "exp": int(_time.time()) + 3600}
        def b64url(data):
            return _b64.urlsafe_b64encode(_json.dumps(data).encode()).rstrip(b"=").decode()
        forged = f"{b64url(header)}.{b64url(payload)}."
        with pytest.raises(HTTPException) as exc_info:
            decode_token(forged)
        assert exc_info.value.status_code == 401

    def test_garbage_token_raises_401(self):
        with pytest.raises(HTTPException) as exc_info:
            decode_token("not.a.jwt")
        assert exc_info.value.status_code == 401

    def test_empty_token_raises_401(self):
        with pytest.raises(HTTPException) as exc_info:
            decode_token("")
        assert exc_info.value.status_code == 401
