import os

os.environ.setdefault("SECRET_KEY", "test-secret-key-with-enough-length")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./test_swiftaid.db")
os.environ.setdefault("GOOGLE_CLIENT_ID", "test-web-client-id.apps.googleusercontent.com")
os.environ.setdefault("PHONE_OTP_DEBUG_MODE", "false")
os.environ.setdefault("AUTO_CREATE_TABLES", "true")

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app3 import PhoneOtpVerifyRequest, app, hash_phone_otp, verify_phone_otp


def test_health_endpoint_reports_oauth_configured():
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["google_oauth"] is True


def test_phone_otp_hash_is_phone_scoped_and_constant_time_verifiable():
    first_hash = hash_phone_otp("123456", "+15551234567")
    second_hash = hash_phone_otp("123456", "+15557654321")

    assert first_hash != second_hash
    assert verify_phone_otp("123456", "+15551234567", first_hash)
    assert not verify_phone_otp("123456", "+15557654321", first_hash)


def test_phone_otp_request_rejects_invalid_code_shape():
    with pytest.raises(ValidationError):
        PhoneOtpVerifyRequest(phone_number="+15551234567", otp_code="12ab")
