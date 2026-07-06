import os
import hashlib
import hmac
import logging
import math
import secrets
import jwt
import requests
from urllib.parse import quote
from pathlib import Path
from uuid import UUID, uuid4
from typing import List, Optional
from dotenv import load_dotenv
from google.oauth2 import id_token
from sqlalchemy.orm import DeclarativeBase
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, FastAPI, Depends, HTTPException, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from google.auth.transport import requests as google_requests
from sqlalchemy import Column, Integer, String, select, delete, ForeignKey, Boolean, UUID as SQLUUID, UniqueConstraint, text
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from pydantic import BaseModel, EmailStr, ConfigDict, Field, field_validator
from passlib.context import CryptContext

load_dotenv(Path(__file__).with_name(".env"))

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("swiftaid.backend")


class AppSettings(BaseModel):
    secret_key: str
    algorithm: str = "HS256"
    google_client_id: Optional[str] = None
    database_url: str = "sqlite+aiosqlite:///./swiftaid.db"
    access_token_expire_minutes: int = Field(default=15, ge=1, le=24 * 60)
    refresh_token_expire_days: int = Field(default=365, ge=1, le=365)
    phone_otp_expire_minutes: int = Field(default=10, ge=1, le=60)
    phone_otp_resend_cooldown_seconds: int = Field(default=30, ge=10, le=600)
    phone_otp_max_attempts: int = Field(default=5, ge=1, le=10)
    phone_otp_debug_mode: bool = False
    auto_create_tables: bool = True
    environment: str = "development"

    @classmethod
    def from_env(cls) -> "AppSettings":
        secret_key = os.getenv("SECRET_KEY")
        environment = os.getenv("ENVIRONMENT", os.getenv("ENV", "development")).lower()
        if not secret_key:
            if environment in {"production", "prod"}:
                raise RuntimeError("SECRET_KEY is required in production.")
            secret_key = secrets.token_urlsafe(48)
            logger.warning("SECRET_KEY is missing; using an ephemeral development key.")

        return cls(
            secret_key=secret_key,
            google_client_id=os.getenv("GOOGLE_CLIENT_ID") or os.getenv("GOOGLE_WEB_CLIENT_ID"),
            database_url=os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./swiftaid.db"),
            access_token_expire_minutes=int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15")),
            refresh_token_expire_days=int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "365")),
            phone_otp_expire_minutes=int(os.getenv("PHONE_OTP_EXPIRE_MINUTES", "10")),
            phone_otp_resend_cooldown_seconds=int(os.getenv("PHONE_OTP_RESEND_COOLDOWN_SECONDS", "30")),
            phone_otp_max_attempts=int(os.getenv("PHONE_OTP_MAX_ATTEMPTS", "5")),
            phone_otp_debug_mode=os.getenv("PHONE_OTP_DEBUG_MODE", "false").lower() == "true",
            auto_create_tables=os.getenv("AUTO_CREATE_TABLES", "true").lower() == "true",
            environment=environment,
        )


settings = AppSettings.from_env()

# --- Configuration from app.py ---
SECRET_KEY = settings.secret_key
ALGORITHM = settings.algorithm
GOOGLE_CLIENT_ID = settings.google_client_id
SQLALCHEMY_DATABASE_URL = settings.database_url
ACCESS_TOKEN_EXPIRE_MINUTES = settings.access_token_expire_minutes
REFRESH_TOKEN_EXPIRE_DAYS = settings.refresh_token_expire_days
PHONE_OTP_EXPIRE_MINUTES = settings.phone_otp_expire_minutes
PHONE_OTP_RESEND_COOLDOWN_SECONDS = settings.phone_otp_resend_cooldown_seconds
PHONE_OTP_MAX_ATTEMPTS = settings.phone_otp_max_attempts
PHONE_OTP_DEBUG_MODE = settings.phone_otp_debug_mode
ROUTE_CACHE_TTL_HOURS = int(os.getenv("ROUTE_CACHE_TTL_HOURS", "12"))
ROUTE_CACHE_ORIGIN_DECIMALS = int(os.getenv("ROUTE_CACHE_ORIGIN_DECIMALS", "3"))
ROUTE_CACHE_DEST_DECIMALS = int(os.getenv("ROUTE_CACHE_DEST_DECIMALS", "5"))
ROUTE_ENRICH_LIMIT = int(os.getenv("ROUTE_ENRICH_LIMIT", "12"))

if not GOOGLE_CLIENT_ID:
    logger.warning("GOOGLE_CLIENT_ID/GOOGLE_WEB_CLIENT_ID is missing; Google OAuth endpoints will reject requests.")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
engine = create_async_engine(SQLALCHEMY_DATABASE_URL, pool_pre_ping=True)
SessionLocal = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)


# --- Database Models ---
class Base(DeclarativeBase):
    pass


# User model from app.py. Auth depends on this exact shape.
class DBUser(Base):
    __tablename__ = "users"

    id = Column(SQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    first_name = Column(String, nullable=False)
    last_name = Column(String, nullable=False)
    full_name = Column(String)
    phone_number = Column(String, unique=True, nullable=False)
    age = Column(Integer, nullable=True)
    gender = Column(String, nullable=True)
    password_hashed = Column(String, nullable=True)
    oauth_id = Column(String, unique=True, nullable=True)
    oauth_provider = Column(String, nullable=True)
    country = Column(String)
    state = Column(String)
    city = Column(String)
    area = Column(String)
    is_complete = Column(Boolean, default=False)


# Refresh-token model from app.py.
class DBRefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id = Column(SQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id = Column(SQLUUID(as_uuid=True), ForeignKey("users.id"))
    token = Column(String, unique=True, index=True)
    revoked = Column(Boolean, default=False)
    created_at = Column(String, default=lambda: datetime.now(timezone.utc).isoformat(), nullable=False)


# Non-auth models from app2.py, adapted to the app.py users.id primary key.
class DBEmergencyContact(Base):
    __tablename__ = "Emergency_contacts"

    contact_id = Column(SQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id = Column(SQLUUID(as_uuid=True), ForeignKey("users.id"), index=True)
    contact_name = Column(String, index=True, nullable=True)
    contact_number = Column(String, index=True)
    relationship = Column(String, index=True)
    priority_order = Column(Integer, index=True)


class DBMedicalInfo(Base):
    __tablename__ = "Medical_info"

    medical_id = Column(SQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id = Column(SQLUUID(as_uuid=True), ForeignKey("users.id"), unique=True)
    bloodGroup = Column(String, index=True)
    allergies = Column(String, index=True)
    chronicConditions = Column(String, index=True)
    currentmedications = Column(String, index=True)


class DBInsuranceInfo(Base):
    __tablename__ = "Insurance_Info"

    insurance_id = Column(SQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id = Column(SQLUUID(as_uuid=True), ForeignKey("users.id"), index=True)
    insurance_type = Column(String, index=True)
    insurance_provider = Column(String, index=True)
    insurance_policy_number = Column(String, unique=True, index=True)
    policy_holder_name = Column(String, nullable=True)
    coverage_type = Column(String, nullable=True)
    expiry_date = Column(String, nullable=True)
    coverage_amount = Column(String, nullable=True)
    document_uri = Column(String, nullable=True)


class DBInsuranceClaim(Base):
    __tablename__ = "Insurance_Claims"

    claim_id = Column(SQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id = Column(SQLUUID(as_uuid=True), ForeignKey("users.id"), index=True, nullable=False)
    title = Column(String, nullable=False)
    amount = Column(String, nullable=False)
    description = Column(String, nullable=True)
    status = Column(String, default="In Review", nullable=False)
    submitted_at = Column(String, default=lambda: datetime.now(timezone.utc).isoformat(), nullable=False)


class DBRouteCache(Base):
    __tablename__ = "route_cache"
    __table_args__ = (
        UniqueConstraint(
            "origin_lat_bucket",
            "origin_lon_bucket",
            "dest_lat_bucket",
            "dest_lon_bucket",
            "travel_mode",
            name="uq_route_cache_key",
        ),
    )

    id = Column(SQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    origin_lat_bucket = Column(String, index=True, nullable=False)
    origin_lon_bucket = Column(String, index=True, nullable=False)
    dest_lat_bucket = Column(String, index=True, nullable=False)
    dest_lon_bucket = Column(String, index=True, nullable=False)
    travel_mode = Column(String, default="driving", nullable=False)
    route_distance_m = Column(Integer, nullable=False)
    eta_seconds = Column(Integer, nullable=False)
    computed_at = Column(String, nullable=False)
    expires_at = Column(String, index=True, nullable=False)


class DBPhoneVerification(Base):
    __tablename__ = "phone_verifications"
    __table_args__ = (
        UniqueConstraint("user_id", "phone_number", name="uq_phone_verification_user_phone"),
    )

    verification_id = Column(SQLUUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id = Column(SQLUUID(as_uuid=True), ForeignKey("users.id"), index=True, nullable=False)
    phone_number = Column(String, index=True, nullable=False)
    code_hash = Column(String, nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    verified = Column(Boolean, default=False, nullable=False)
    consumed = Column(Boolean, default=False, nullable=False)
    last_sent_at = Column(String, nullable=False)
    expires_at = Column(String, nullable=False)
    verified_at = Column(String, nullable=True)


# --- Pydantic Models for app2.py non-auth routes ---
class UserResponse(BaseModel):
    id: UUID
    username: str
    email: EmailStr
    first_name: str
    last_name: str
    full_name: Optional[str] = None
    phone_number: str
    age: Optional[int] = None
    gender: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    area: Optional[str] = None
    is_complete: bool

    model_config = ConfigDict(from_attributes=True)


class UserUpdate(BaseModel):
    username: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    full_name: Optional[str] = None
    phone_number: Optional[str] = None
    age: Optional[int] = Field(default=None, ge=1, le=120)
    gender: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    area: Optional[str] = None


class DBEmergencyContactBase(BaseModel):
    user_id: Optional[UUID] = None
    contact_name: Optional[str] = None
    contact_number: str
    relationship: str
    priority_order: int


class EmergencyContactCreate(DBEmergencyContactBase):
    pass


class EmergencyContactUpdate(BaseModel):
    contact_name: Optional[str] = None
    contact_number: Optional[str] = None
    relationship: Optional[str] = None
    priority_order: Optional[int] = None


class EmergencyContactResponse(DBEmergencyContactBase):
    contact_id: UUID
    model_config = ConfigDict(from_attributes=True)


class DBMedicalInfoBase(BaseModel):
    bloodGroup: str
    allergies: str
    chronicConditions: str
    currentmedications: str


class MedicalInfoUpdate(BaseModel):
    bloodGroup: Optional[str] = None
    allergies: Optional[str] = None
    chronicConditions: Optional[str] = None
    currentmedications: Optional[str] = None


class MedicalInfoCreate(DBMedicalInfoBase):
    user_id: Optional[UUID] = None


class MedicalInfoResponse(DBMedicalInfoBase):
    medical_id: UUID
    user_id: UUID
    model_config = ConfigDict(from_attributes=True)


class DBInsuranceInfoBase(BaseModel):
    user_id: Optional[UUID] = None
    insurance_type: str
    insurance_provider: str
    insurance_policy_number: str
    policy_holder_name: Optional[str] = None
    coverage_type: Optional[str] = None
    expiry_date: Optional[str] = None
    coverage_amount: Optional[str] = None
    document_uri: Optional[str] = None


class InsuranceInfoUpdate(BaseModel):
    insurance_type: Optional[str] = None
    insurance_provider: Optional[str] = None
    insurance_policy_number: Optional[str] = None
    policy_holder_name: Optional[str] = None
    coverage_type: Optional[str] = None
    expiry_date: Optional[str] = None
    coverage_amount: Optional[str] = None
    document_uri: Optional[str] = None


class InsuranceInfoCreate(DBInsuranceInfoBase):
    pass


class InsuranceInfoResponse(DBInsuranceInfoBase):
    insurance_id: UUID
    model_config = ConfigDict(from_attributes=True)


class InsuranceClaimCreate(BaseModel):
    title: str
    amount: str
    description: Optional[str] = None

    @field_validator("title", "amount")
    @classmethod
    def validate_required_claim_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("FIELD_REQUIRED")
        return value


class InsuranceClaimResponse(BaseModel):
    claim_id: UUID
    title: str
    amount: str
    description: Optional[str] = None
    status: str
    submitted_at: str

    model_config = ConfigDict(from_attributes=True)


class PhoneOtpSendRequest(BaseModel):
    phone_number: str

    @field_validator("phone_number")
    @classmethod
    def validate_phone_number(cls, value: str) -> str:
        normalized = normalize_phone_number(value)
        if len(normalized) < 7:
            raise ValueError("PHONE_INVALID")
        return normalized


class PhoneOtpVerifyRequest(BaseModel):
    phone_number: str
    otp_code: str

    @field_validator("phone_number")
    @classmethod
    def validate_phone_number(cls, value: str) -> str:
        normalized = normalize_phone_number(value)
        if len(normalized) < 7:
            raise ValueError("PHONE_INVALID")
        return normalized

    @field_validator("otp_code")
    @classmethod
    def validate_otp_code(cls, value: str) -> str:
        code = value.strip()
        if len(code) != 6 or not code.isdigit():
            raise ValueError("OTP_INVALID")
        return code


class PhoneOtpResponse(BaseModel):
    detail: str
    phone_number: str
    expires_in_seconds: int
    debug_code: Optional[str] = None


# --- Auth Pydantic Models from app.py ---
class CompleteProfileRequest(BaseModel):
    username: str
    fullName: str
    age: int = Field(ge=1, le=120)
    gender: str = Field(min_length=1)
    dialCode: str
    phone: str
    country: str
    state: str
    city: str
    area: Optional[str]
    password: Optional[str] = None

    @field_validator("username", "fullName", "country", "state", "city")
    @classmethod
    def validate_required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("FIELD_REQUIRED")
        return value


class RefreshTokenRequest(BaseModel):
    refreshToken: str

    @field_validator("refreshToken")
    @classmethod
    def validate_refresh_token(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("REFRESH_TOKEN_REQUIRED")
        return value


class GoogleToken(BaseModel):
    idToken: str

    @field_validator("idToken")
    @classmethod
    def validate_id_token(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("GOOGLE_ID_TOKEN_REQUIRED")
        return value


class EmailLoginRequest(BaseModel):
    email: EmailStr
    password: str

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if not value:
            raise ValueError("PASSWORD_REQUIRED")
        return value


class EmailRegisterRequest(CompleteProfileRequest):
    email: EmailStr
    password: str = Field(min_length=6)

    @field_validator("password")
    @classmethod
    def validate_register_password(cls, value: str) -> str:
        if len(value) < 6:
            raise ValueError("PASSWORD_TOO_SHORT")
        return value


class UserSettingsResponse(BaseModel):
    user: UserResponse
    emergency_contacts: List[EmergencyContactResponse]
    medical_info: List[MedicalInfoResponse]
    insurance_info: List[InsuranceInfoResponse]


# --- Helpers from app.py ---
def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def create_refresh_token(data: dict):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str):
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])


def normalize_phone_number(phone_number: str) -> str:
    return "".join(char for char in phone_number.strip() if char.isdigit() or char == "+")


def haversine_meters(start_lat: float, start_lon: float, end_lat: float, end_lon: float) -> float:
    earth_radius_m = 6_371_000.0
    d_lat = math.radians(end_lat - start_lat)
    d_lon = math.radians(end_lon - start_lon)
    lat_1 = math.radians(start_lat)
    lat_2 = math.radians(end_lat)
    a = math.sin(d_lat / 2.0) ** 2 + math.cos(lat_1) * math.cos(lat_2) * math.sin(d_lon / 2.0) ** 2
    return earth_radius_m * 2.0 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))


def format_osm_address(tags: dict) -> str:
    direct = tags.get("addr:full") or tags.get("address")
    if direct:
        return direct
    parts = [
        tags.get("addr:housenumber"),
        tags.get("addr:street"),
        tags.get("addr:suburb"),
        tags.get("addr:city") or tags.get("addr:town") or tags.get("addr:village"),
        tags.get("addr:state"),
    ]
    return ", ".join(part for part in parts if part) or "Live OpenStreetMap location"


def hash_phone_otp(code: str, phone_number: str = "") -> str:
    message = f"{normalize_phone_number(phone_number)}:{code.strip()}".encode("utf-8")
    return hmac.new(SECRET_KEY.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_phone_otp(code: str, phone_number: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_phone_otp(code, phone_number), expected_hash)


def generate_phone_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


async def get_phone_verification(db: AsyncSession, user_id: UUID, phone_number: str):
    result = await db.execute(
        select(DBPhoneVerification).filter(
            DBPhoneVerification.user_id == user_id,
            DBPhoneVerification.phone_number == phone_number,
        )
    )
    return result.scalars().first()


async def issue_phone_verification(db: AsyncSession, user_id: UUID, phone_number: str) -> tuple[str, DBPhoneVerification]:
    normalized_phone = normalize_phone_number(phone_number)
    verification = await get_phone_verification(db, user_id, normalized_phone)
    now = datetime.now(timezone.utc)
    code = generate_phone_otp()
    expires_at = now + timedelta(minutes=PHONE_OTP_EXPIRE_MINUTES)

    if verification:
        last_sent_at = verification.last_sent_at
        if isinstance(last_sent_at, str):
            try:
                last_sent_at_dt = datetime.fromisoformat(last_sent_at)
                if last_sent_at_dt.tzinfo is None:
                    last_sent_at_dt = last_sent_at_dt.replace(tzinfo=timezone.utc)
                if now - last_sent_at_dt < timedelta(seconds=PHONE_OTP_RESEND_COOLDOWN_SECONDS):
                    raise HTTPException(status_code=429, detail="OTP_TOO_SOON")
            except ValueError:
                pass
        verification.code_hash = hash_phone_otp(code, normalized_phone)
        verification.attempts = 0
        verification.verified = False
        verification.consumed = False
        verification.last_sent_at = now.isoformat()
        verification.expires_at = expires_at.isoformat()
        verification.verified_at = None
    else:
        verification = DBPhoneVerification(
            user_id=user_id,
            phone_number=normalized_phone,
            code_hash=hash_phone_otp(code, normalized_phone),
            attempts=0,
            verified=False,
            consumed=False,
            last_sent_at=now.isoformat(),
            expires_at=expires_at.isoformat(),
            verified_at=None,
        )
        db.add(verification)

    try:
        await db.commit()
        await db.refresh(verification)
    except IntegrityError:
        await db.rollback()
        logger.exception("Phone verification write failed")
        raise HTTPException(status_code=409, detail="OTP_REQUEST_CONFLICT")
    return code, verification


async def require_verified_phone_otp(db: AsyncSession, user_id: UUID, phone_number: str) -> DBPhoneVerification:
    normalized_phone = normalize_phone_number(phone_number)
    verification = await get_phone_verification(db, user_id, normalized_phone)
    if not verification:
        raise HTTPException(status_code=400, detail="PHONE_NOT_VERIFIED")

    now = datetime.now(timezone.utc)
    try:
        expires_at = datetime.fromisoformat(verification.expires_at)
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
    except ValueError:
        raise HTTPException(status_code=400, detail="PHONE_NOT_VERIFIED")

    if verification.consumed or not verification.verified or expires_at <= now:
        raise HTTPException(status_code=400, detail="PHONE_NOT_VERIFIED")

    verification.consumed = True
    return verification


def _allowed_google_client_ids() -> list[str]:
    extra_client_ids = []
    for env_name in ("GOOGLE_ALLOWED_CLIENT_IDS", "GOOGLE_ANDROID_CLIENT_IDS"):
        extra_client_ids.extend(
            candidate.strip()
            for candidate in os.getenv(env_name, "").split(",")
            if candidate.strip()
        )
    candidates = [
        GOOGLE_CLIENT_ID,
        os.getenv("GOOGLE_WEB_CLIENT_ID"),
        *extra_client_ids,
    ]
    seen: set[str] = set()
    ordered: list[str] = []
    for candidate in candidates:
        if candidate and candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return ordered


def verify_google_id_token(id_token_value: str) -> dict:
    client_ids = _allowed_google_client_ids()
    if not client_ids:
        raise HTTPException(status_code=500, detail="GOOGLE_CLIENT_ID_NOT_CONFIGURED")

    last_error: Optional[Exception] = None
    google_user: Optional[dict] = None
    for client_id in client_ids:
        try:
            google_user = id_token.verify_oauth2_token(
                id_token_value,
                google_requests.Request(),
                client_id,
            )
            break
        except ValueError as exc:
            last_error = exc
            logger.warning("Google token verification failed for audience %s: %s", client_id, exc)
        except Exception:
            logger.exception("Google token verification failed unexpectedly for audience %s", client_id)
            raise HTTPException(status_code=401, detail="GOOGLE_TOKEN_INVALID")

    if google_user is None:
        try:
            claims = jwt.decode(id_token_value, options={"verify_signature": False})
            logger.warning(
                "Google token rejected. aud=%s azp=%s iss=%s allowed=%s last_error=%s",
                claims.get("aud"),
                claims.get("azp"),
                claims.get("iss"),
                client_ids,
                last_error,
            )
        except Exception:
            logger.warning("Google token verification failed for all audiences: %s", last_error)
        raise HTTPException(status_code=401, detail="GOOGLE_TOKEN_INVALID")

    email = google_user.get("email")
    if not email:
        raise HTTPException(status_code=400, detail="GOOGLE_EMAIL_MISSING")
    if google_user.get("email_verified") is False:
        raise HTTPException(status_code=401, detail="GOOGLE_EMAIL_NOT_VERIFIED")
    return google_user


async def issue_auth_response(
    db: AsyncSession,
    user: DBUser,
    include_completion: bool = False,
) -> dict:
    access_token = create_access_token(data={"sub": str(user.id)})
    refresh_token = create_refresh_token(data={"sub": str(user.id)})
    db.add(DBRefreshToken(user_id=user.id, token=refresh_token))
    await db.commit()

    response = {
        "accessToken": access_token,
        "refreshToken": refresh_token,
        "tokenType": "bearer",
    }
    if include_completion:
        response["isComplete"] = user.is_complete
    return response


def get_user_id_from_bearer(authorization: str = Header(default=None)) -> UUID:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="UNAUTHORIZED")

    token = authorization.split(" ", 1)[1]
    try:
        payload = decode_token(token)
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(status_code=401, detail="INVALID_TOKEN")
        return UUID(user_id)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="TOKEN_EXPIRED")
    except Exception:
        raise HTTPException(status_code=401, detail="INVALID_TOKEN")


async def get_db():
    async with SessionLocal() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def _ensure_sqlite_schema(conn) -> None:
    """Add columns introduced after older local DB files were created."""
    if not SQLALCHEMY_DATABASE_URL.startswith("sqlite"):
        return

    def _migrate(sync_conn):
        rows = sync_conn.execute(
            text("PRAGMA table_info(refresh_tokens)")
        ).fetchall()
        column_names = {row[1] for row in rows}
        if "created_at" not in column_names:
            sync_conn.execute(
                text(
                    "ALTER TABLE refresh_tokens "
                    "ADD COLUMN created_at VARCHAR DEFAULT ''"
                )
            )
            sync_conn.execute(
                text(
                    "UPDATE refresh_tokens "
                    "SET created_at = datetime('now') "
                    "WHERE created_at IS NULL OR created_at = ''"
                )
            )
            logger.info("Migrated refresh_tokens: added created_at column")

    await conn.run_sync(_migrate)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.auto_create_tables:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await _ensure_sqlite_schema(conn)
    yield


app = FastAPI(
    title="SwiftAid API",
    version="1.0.0",
    lifespan=lifespan,
)
system_router = APIRouter(tags=["system"])


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    errors = []
    for error in exc.errors():
        safe_error = dict(error)
        if "ctx" in safe_error:
            safe_error["ctx"] = {key: str(value) for key, value in safe_error["ctx"].items()}
        errors.append(safe_error)
    logger.warning("Validation failed path=%s errors=%s", request.url.path, errors)
    return JSONResponse(status_code=422, content={"detail": "VALIDATION_ERROR", "errors": errors})


@app.exception_handler(SQLAlchemyError)
async def database_exception_handler(request: Request, exc: SQLAlchemyError):
    logger.exception("Database error path=%s", request.url.path)
    return JSONResponse(status_code=500, content={"detail": "DATABASE_ERROR"})


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error path=%s", request.url.path)
    return JSONResponse(status_code=500, content={"detail": "INTERNAL_SERVER_ERROR"})


@app.middleware("http")
async def log_requests(request: Request, call_next):
    logger.info("request method=%s path=%s", request.method, request.url.path)
    response = await call_next(request)
    logger.info("response method=%s path=%s status=%s", request.method, request.url.path, response.status_code)
    return response


@system_router.get("/health")
async def health_check():
    return {
        "status": "ok",
        "environment": settings.environment,
        "database": "configured",
        "google_oauth": bool(GOOGLE_CLIENT_ID),
    }


@system_router.get("/")
async def root_check():
    return await health_check()


@system_router.get("/health/db")
async def database_health_check(db: AsyncSession = Depends(get_db)):
    await db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "reachable"}


@system_router.get("/get-config")
async def get_runtime_config():
    return {
        "config_version": int(os.getenv("CRASH_CONFIG_VERSION", "1")),
        "impact_threshold_g": float(os.getenv("IMPACT_THRESHOLD_G", "10.0")),
        "audio_crash_db": float(os.getenv("AUDIO_CRASH_DB", "100.0")),
        "stillness_stddev_g": float(os.getenv("STILLNESS_STDDEV_G", "0.5")),
    }


@system_router.post("/upload-crash-data")
async def upload_crash_data(request: Request):
    body = await request.body()
    upload_dir = Path(os.getenv("CRASH_DATA_UPLOAD_DIR", Path(__file__).with_name("training_uploads")))
    upload_dir.mkdir(parents=True, exist_ok=True)
    file_path = upload_dir / f"crash_data_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}.multipart"
    file_path.write_bytes(body)
    kshiti_api_url = os.getenv("KSHITI_TRAINING_API_URL", "").rstrip("/")
    if kshiti_api_url:
        try:
            requests.post(
                f"{kshiti_api_url}/training/csv",
                data=body,
                headers={"Content-Type": request.headers.get("content-type", "application/octet-stream")},
                timeout=15,
            ).raise_for_status()
        except Exception:
            logger.warning("Could not forward crash CSV to Kshiti training API", exc_info=True)
    return {"detail": "CRASH_DATA_RECEIVED", "storage_path": str(file_path)}


async def build_merged_pois(lat: float, lon: float, radius_m: int, limit: int) -> list[dict]:
    radius = max(500, min(radius_m, 15000))
    max_results = max(1, min(limit, 120))
    query = f"""
    [out:json][timeout:12];
    (
      node(around:{radius},{lat},{lon})["amenity"~"^(hospital|clinic|doctors|pharmacy|police|fire_station|fuel|parking|atm|bank|post_office)$"];
      way(around:{radius},{lat},{lon})["amenity"~"^(hospital|clinic|doctors|pharmacy|police|fire_station|fuel|parking|atm|bank|post_office)$"];
      relation(around:{radius},{lat},{lon})["amenity"~"^(hospital|clinic|doctors|pharmacy|police|fire_station|fuel|parking|atm|bank|post_office)$"];
      node(around:{radius},{lat},{lon})["shop"~"^(car_repair|vehicle_repair|auto_repair|garage|chemist|tyres)$"];
      way(around:{radius},{lat},{lon})["shop"~"^(car_repair|vehicle_repair|auto_repair|garage|chemist|tyres)$"];
      relation(around:{radius},{lat},{lon})["shop"~"^(car_repair|vehicle_repair|auto_repair|garage|chemist|tyres)$"];
      node(around:{radius},{lat},{lon})["emergency"="ambulance_station"];
      way(around:{radius},{lat},{lon})["emergency"="ambulance_station"];
      relation(around:{radius},{lat},{lon})["emergency"="ambulance_station"];
    );
    out center tags {max_results};
    """
    try:
        response = requests.post(
            "https://overpass-api.de/api/interpreter",
            data={"data": query},
            timeout=15,
            headers={"User-Agent": "SwiftAid/1.0 nearby-service-sync"},
        )
        response.raise_for_status()
        elements = response.json().get("elements", [])
    except Exception:
        logger.exception("Nearby POI lookup failed")
        elements = []

    pois = []
    seen: set[str] = set()
    for element in elements:
        tags = element.get("tags") or {}
        poi_lat = element.get("lat") or (element.get("center") or {}).get("lat")
        poi_lon = element.get("lon") or (element.get("center") or {}).get("lon")
        if poi_lat is None or poi_lon is None:
            continue
        name = tags.get("name") or tags.get("operator") or "Nearby service"
        raw_type = normalize_poi_type(tags.get("amenity") or tags.get("shop") or tags.get("emergency") or "service")
        dedupe_key = f"{raw_type}:{name}:{round(float(poi_lat), 5)}:{round(float(poi_lon), 5)}"
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        distance = int(haversine_meters(lat, lon, float(poi_lat), float(poi_lon)))
        pois.append(
            {
                "name": name,
                "address": format_osm_address(tags),
                "lat": float(poi_lat),
                "lon": float(poi_lon),
                "type": raw_type,
                "distance_m": distance,
                "sources": ["osm"],
                "phone": tags.get("phone") or tags.get("contact:phone") or "",
            }
        )

    pois.extend(fetch_mappls_nearby(lat, lon, radius, seen))
    return sorted(pois, key=lambda item: item["distance_m"])[: min(max_results * 2, 120)]


@system_router.get("/nearby/merged")
async def nearby_merged(
    lat: float,
    lon: float,
    radius_m: int = 5000,
    limit: int = 80,
    db: AsyncSession = Depends(get_db),
):
    max_results = max(1, min(limit, 120))
    sorted_pois = await build_merged_pois(lat, lon, radius_m, max_results)
    await cleanup_expired_route_cache(db)
    await enrich_route_eta(lat, lon, sorted_pois[:ROUTE_ENRICH_LIMIT], db)
    return sorted(
        sorted_pois,
        key=lambda item: (item.get("eta_seconds") or 2_147_483_647, item["distance_m"]),
    )[:max_results]


@system_router.get("/nearby/category")
async def nearby_category(
    lat: float,
    lon: float,
    type: str,
    radius_m: int = 5000,
    limit: int = 80,
    db: AsyncSession = Depends(get_db),
):
    max_results = max(1, min(limit, 120))
    category = normalize_poi_type(type)
    candidates = await build_merged_pois(lat, lon, radius_m, 120)
    filtered = [poi for poi in candidates if normalize_poi_type(str(poi.get("type", ""))) == category][:max_results]
    await cleanup_expired_route_cache(db)
    await enrich_route_eta(lat, lon, filtered, db)
    return sorted(
        filtered,
        key=lambda item: (item.get("eta_seconds") or 2_147_483_647, item["distance_m"]),
    )


def fetch_mappls_nearby(lat: float, lon: float, radius_m: int, seen: set[str]) -> list[dict]:
    access_token = os.getenv("MAPPLS_ACCESS_TOKEN") or os.getenv("MAPPLS_REST_API_KEY")
    if not access_token:
        return []

    keyword_to_type = {
        "hospital": "hospital",
        "police station": "police",
        "fire station": "fire_station",
        "pharmacy": "pharmacy",
        "fuel": "fuel",
        "petrol pump": "fuel",
        "gas station": "fuel",
        "mechanic": "mechanic",
        "car repair": "mechanic",
        "garage": "mechanic",
        "atm": "atm",
        "bank": "bank",
        "post office": "post_office",
    }
    pois: list[dict] = []
    for keyword, poi_type in keyword_to_type.items():
        try:
            response = requests.get(
                "https://search.mappls.com/search/places/nearby/json",
                params={
                    "keywords": keyword,
                    "refLocation": f"{lat},{lon}",
                    "radius": radius_m,
                    "access_token": access_token,
                },
                timeout=8,
                headers={"User-Agent": "SwiftAid/1.0 nearby-service-sync"},
            )
            response.raise_for_status()
            records = response.json().get("suggestedLocations") or []
        except Exception:
            logger.warning("Mappls nearby lookup failed for keyword=%s", keyword, exc_info=True)
            continue

        for record in records:
            poi_lat = record.get("latitude")
            poi_lon = record.get("longitude")
            if poi_lat is None or poi_lon is None:
                continue
            name = record.get("placeName") or record.get("name") or keyword.title()
            dedupe_key = f"{poi_type}:{name}:{round(float(poi_lat), 5)}:{round(float(poi_lon), 5)}"
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            pois.append(
                {
                    "name": name,
                    "address": record.get("placeAddress") or record.get("address") or "",
                    "lat": float(poi_lat),
                    "lon": float(poi_lon),
                    "type": poi_type,
                    "distance_m": int(record.get("distance") or haversine_meters(lat, lon, float(poi_lat), float(poi_lon))),
                    "sources": ["mappls"],
                    "phone": record.get("mobileNo") or record.get("landlineNo") or record.get("contact") or record.get("phone") or "",
                }
            )
    return pois


def route_bucket(value: float, decimals: int) -> str:
    return f"{round(float(value), decimals):.{decimals}f}"


def route_cache_key(lat: float, lon: float, poi: dict, travel_mode: str = "driving") -> tuple[str, str, str, str, str]:
    return (
        route_bucket(lat, ROUTE_CACHE_ORIGIN_DECIMALS),
        route_bucket(lon, ROUTE_CACHE_ORIGIN_DECIMALS),
        route_bucket(float(poi["lat"]), ROUTE_CACHE_DEST_DECIMALS),
        route_bucket(float(poi["lon"]), ROUTE_CACHE_DEST_DECIMALS),
        travel_mode,
    )


async def cleanup_expired_route_cache(db: AsyncSession) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    await db.execute(delete(DBRouteCache).where(DBRouteCache.expires_at <= now_iso))
    await db.commit()


async def apply_cached_routes(lat: float, lon: float, pois: list[dict], db: AsyncSession) -> None:
    if not pois:
        return
    origin_lat = route_bucket(lat, ROUTE_CACHE_ORIGIN_DECIMALS)
    origin_lon = route_bucket(lon, ROUTE_CACHE_ORIGIN_DECIMALS)
    now_iso = datetime.now(timezone.utc).isoformat()
    result = await db.execute(
        select(DBRouteCache).filter(
            DBRouteCache.origin_lat_bucket == origin_lat,
            DBRouteCache.origin_lon_bucket == origin_lon,
            DBRouteCache.travel_mode == "driving",
            DBRouteCache.expires_at > now_iso,
        )
    )
    cached = {
        (row.dest_lat_bucket, row.dest_lon_bucket): row
        for row in result.scalars().all()
    }
    for poi in pois:
        key = (
            route_bucket(float(poi["lat"]), ROUTE_CACHE_DEST_DECIMALS),
            route_bucket(float(poi["lon"]), ROUTE_CACHE_DEST_DECIMALS),
        )
        route = cached.get(key)
        if route:
            poi["route_distance_m"] = route.route_distance_m
            poi["eta_seconds"] = route.eta_seconds


def fetch_osrm_table_routes(lat: float, lon: float, pois: list[dict]) -> dict[int, tuple[int, int]]:
    if not pois:
        return {}
    osrm_base_url = os.getenv("OSRM_BASE_URL", "https://router.project-osrm.org").rstrip("/")
    coords = ";".join([f"{lon},{lat}"] + [f"{poi['lon']},{poi['lat']}" for poi in pois])
    destinations = ";".join(str(index) for index in range(1, len(pois) + 1))
    response = requests.get(
        f"{osrm_base_url}/table/v1/driving/{quote(coords, safe=';,:')}",
        params={
            "sources": "0",
            "destinations": destinations,
            "annotations": "distance,duration",
        },
        timeout=8,
        headers={"User-Agent": "SwiftAid/1.0 nearby-service-sync"},
    )
    response.raise_for_status()
    payload = response.json()
    distances = (payload.get("distances") or [[]])[0]
    durations = (payload.get("durations") or [[]])[0]
    routes: dict[int, tuple[int, int]] = {}
    for index, poi in enumerate(pois):
        distance = distances[index] if index < len(distances) else None
        duration = durations[index] if index < len(durations) else None
        if distance is not None and duration is not None:
            routes[index] = (int(distance), int(duration))
    return routes


def fetch_osrm_single_route(lat: float, lon: float, poi: dict) -> tuple[int, int] | None:
    osrm_base_url = os.getenv("OSRM_BASE_URL", "https://router.project-osrm.org").rstrip("/")
    coords = f"{lon},{lat};{poi['lon']},{poi['lat']}"
    response = requests.get(
        f"{osrm_base_url}/route/v1/driving/{quote(coords, safe=';,:')}",
        params={"overview": "false", "alternatives": "false", "steps": "false"},
        timeout=5,
        headers={"User-Agent": "SwiftAid/1.0 nearby-service-sync"},
    )
    response.raise_for_status()
    routes = response.json().get("routes") or []
    if not routes:
        return None
    route = routes[0]
    return int(route.get("distance", poi["distance_m"])), int(route.get("duration", 0))


async def upsert_route_cache(
    db: AsyncSession,
    lat: float,
    lon: float,
    poi: dict,
    route_distance_m: int,
    eta_seconds: int,
) -> None:
    origin_lat, origin_lon, dest_lat, dest_lon, travel_mode = route_cache_key(lat, lon, poi)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=ROUTE_CACHE_TTL_HOURS)
    result = await db.execute(
        select(DBRouteCache).filter(
            DBRouteCache.origin_lat_bucket == origin_lat,
            DBRouteCache.origin_lon_bucket == origin_lon,
            DBRouteCache.dest_lat_bucket == dest_lat,
            DBRouteCache.dest_lon_bucket == dest_lon,
            DBRouteCache.travel_mode == travel_mode,
        )
    )
    cached = result.scalars().first()
    if cached:
        cached.route_distance_m = route_distance_m
        cached.eta_seconds = eta_seconds
        cached.computed_at = now.isoformat()
        cached.expires_at = expires_at.isoformat()
    else:
        db.add(
            DBRouteCache(
                origin_lat_bucket=origin_lat,
                origin_lon_bucket=origin_lon,
                dest_lat_bucket=dest_lat,
                dest_lon_bucket=dest_lon,
                travel_mode=travel_mode,
                route_distance_m=route_distance_m,
                eta_seconds=eta_seconds,
                computed_at=now.isoformat(),
                expires_at=expires_at.isoformat(),
            )
        )
    try:
        await db.flush()
    except IntegrityError:
        await db.rollback()
        result = await db.execute(
            select(DBRouteCache).filter(
                DBRouteCache.origin_lat_bucket == origin_lat,
                DBRouteCache.origin_lon_bucket == origin_lon,
                DBRouteCache.dest_lat_bucket == dest_lat,
                DBRouteCache.dest_lon_bucket == dest_lon,
                DBRouteCache.travel_mode == travel_mode,
            )
        )
        cached = result.scalars().first()
        if cached:
            cached.route_distance_m = route_distance_m
            cached.eta_seconds = eta_seconds
            cached.computed_at = now.isoformat()
            cached.expires_at = expires_at.isoformat()
            await db.flush()


async def enrich_route_eta(lat: float, lon: float, pois: list[dict], db: AsyncSession) -> None:
    await apply_cached_routes(lat, lon, pois, db)
    missing = [poi for poi in pois if not poi.get("route_distance_m")]
    logger.debug("Route enrichment candidates=%s cache_hits=%s cache_misses=%s", len(pois), len(pois) - len(missing), len(missing))
    if not missing:
        return

    for start in range(0, len(missing), 24):
        chunk = missing[start:start + 24]
        resolved: set[int] = set()
        try:
            table_routes = fetch_osrm_table_routes(lat, lon, chunk)
            logger.debug("OSRM table route lookup requested=%s resolved=%s", len(chunk), len(table_routes))
            for index, (distance, duration) in table_routes.items():
                poi = chunk[index]
                poi["route_distance_m"] = distance
                poi["eta_seconds"] = duration
                await upsert_route_cache(db, lat, lon, poi, distance, duration)
                resolved.add(index)
        except Exception:
            logger.debug("OSRM table route lookup failed", exc_info=True)

        for index, poi in enumerate(chunk):
            if index in resolved:
                continue
            try:
                route = fetch_osrm_single_route(lat, lon, poi)
                if route:
                    distance, duration = route
                    poi["route_distance_m"] = distance
                    poi["eta_seconds"] = duration
                    await upsert_route_cache(db, lat, lon, poi, distance, duration)
            except Exception:
                logger.debug("Route ETA unavailable for %s", poi.get("name"), exc_info=True)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        logger.debug("Route cache commit skipped after concurrent insert conflict", exc_info=True)


def normalize_poi_type(raw_type: str) -> str:
    return {
        "hospitals": "hospital",
        "clinic": "hospital",
        "doctors": "hospital",
        "car_repair": "mechanic",
        "vehicle_repair": "mechanic",
        "auto_repair": "mechanic",
        "garage": "mechanic",
        "tyres": "mechanic",
        "chemist": "pharmacy",
        "fire": "fire_station",
        "ambulance_station": "ambulance",
        "banks": "bank",
        "post office": "post_office",
    }.get(raw_type.lower().strip(), raw_type.lower().strip())


app.include_router(system_router)


# --- User routes from app2.py, adapted to app.py user model ---
@app.get("/users/{user_id}", response_model=UserResponse)
async def read_user(user_id: UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DBUser).filter(DBUser.id == user_id))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


async def build_user_settings(user_id: UUID, db: AsyncSession) -> UserSettingsResponse:
    user_result = await db.execute(select(DBUser).filter(DBUser.id == user_id))
    user = user_result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    emergency_result = await db.execute(
        select(DBEmergencyContact)
        .filter(DBEmergencyContact.user_id == user_id)
        .order_by(DBEmergencyContact.priority_order)
    )
    medical_result = await db.execute(select(DBMedicalInfo).filter(DBMedicalInfo.user_id == user_id))
    insurance_result = await db.execute(select(DBInsuranceInfo).filter(DBInsuranceInfo.user_id == user_id))

    return UserSettingsResponse(
        user=user,
        emergency_contacts=emergency_result.scalars().all(),
        medical_info=medical_result.scalars().all(),
        insurance_info=insurance_result.scalars().all(),
    )


@app.post("/me/phone/send-otp", response_model=PhoneOtpResponse)
async def send_my_phone_otp(
    data: PhoneOtpSendRequest,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    normalized_phone = normalize_phone_number(data.phone_number)
    if not normalized_phone:
        raise HTTPException(status_code=400, detail="PHONE_REQUIRED")

    existing_phone = await db.execute(
        select(DBUser).filter(
            DBUser.phone_number == normalized_phone,
            DBUser.id != current_user_id,
        )
    )
    if existing_phone.scalars().first():
        raise HTTPException(status_code=409, detail="PHONE_TAKEN")

    code, verification = await issue_phone_verification(db, current_user_id, normalized_phone)
    if PHONE_OTP_DEBUG_MODE:
        logger.info("[PHONE_OTP_DEBUG] user=%s phone=%s otp=%s", current_user_id, normalized_phone, code)

    return PhoneOtpResponse(
        detail="OTP_SENT",
        phone_number=verification.phone_number,
        expires_in_seconds=PHONE_OTP_EXPIRE_MINUTES * 60,
        debug_code=code if PHONE_OTP_DEBUG_MODE else None,
    )


@app.post("/me/phone/verify-otp", response_model=PhoneOtpResponse)
async def verify_my_phone_otp(
    data: PhoneOtpVerifyRequest,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    normalized_phone = normalize_phone_number(data.phone_number)
    verification = await get_phone_verification(db, current_user_id, normalized_phone)
    if not verification:
        raise HTTPException(status_code=404, detail="OTP_NOT_REQUESTED")

    now = datetime.now(timezone.utc)
    try:
        expires_at = datetime.fromisoformat(verification.expires_at)
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
    except ValueError:
        raise HTTPException(status_code=400, detail="OTP_EXPIRED")

    if verification.consumed:
        raise HTTPException(status_code=400, detail="OTP_ALREADY_USED")
    if expires_at <= now:
        raise HTTPException(status_code=400, detail="OTP_EXPIRED")
    if verification.attempts >= PHONE_OTP_MAX_ATTEMPTS:
        raise HTTPException(status_code=429, detail="OTP_ATTEMPTS_EXCEEDED")

    if not verify_phone_otp(data.otp_code, normalized_phone, verification.code_hash):
        verification.attempts += 1
        await db.commit()
        raise HTTPException(status_code=400, detail="OTP_INVALID")

    verification.verified = True
    verification.verified_at = now.isoformat()
    await db.commit()
    await db.refresh(verification)

    return PhoneOtpResponse(
        detail="PHONE_VERIFIED",
        phone_number=verification.phone_number,
        expires_in_seconds=PHONE_OTP_EXPIRE_MINUTES * 60,
    )


@app.get("/users/{user_id}/settings", response_model=UserSettingsResponse)
async def read_user_settings(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")
    return await build_user_settings(user_id, db)


@app.get("/me/settings", response_model=UserSettingsResponse)
async def read_my_settings(
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await build_user_settings(current_user_id, db)


@app.put("/users/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: UUID,
    updated_data: UserUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBUser).filter(DBUser.id == user_id))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if updated_data.username and updated_data.username != user.username:
        result2 = await db.execute(select(DBUser).filter(DBUser.username == updated_data.username))
        if result2.scalars().first():
            raise HTTPException(status_code=400, detail="Username already taken")

    if updated_data.phone_number:
        updated_data.phone_number = normalize_phone_number(updated_data.phone_number)

    if updated_data.phone_number and updated_data.phone_number != user.phone_number:
        result3 = await db.execute(select(DBUser).filter(DBUser.phone_number == updated_data.phone_number))
        if result3.scalars().first():
            raise HTTPException(status_code=400, detail="Phone number already registered")
        await require_verified_phone_otp(db, user_id, updated_data.phone_number)

    if updated_data.age is not None and updated_data.age < 1:
        raise HTTPException(status_code=400, detail="INVALID_AGE")
    if updated_data.gender is not None and not updated_data.gender.strip():
        raise HTTPException(status_code=400, detail="INVALID_GENDER")

    update_fields = updated_data.model_dump(exclude_unset=True)
    for field, value in update_fields.items():
        setattr(user, field, value)

    await db.commit()
    await db.refresh(user)
    return user


@app.patch("/users/{user_id}", response_model=UserResponse)
async def patch_user(
    user_id: UUID,
    updated_data: UserUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    return await update_user(user_id, updated_data, db)


@app.put("/me/profile", response_model=UserResponse)
async def update_my_profile(
    updated_data: UserUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await update_user(current_user_id, updated_data, db, current_user_id)


@app.delete("/users/{user_id}")
async def delete_user(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBUser).filter(DBUser.id == user_id))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    await db.delete(user)
    await db.commit()
    return {"detail": "User deleted successfully"}


# --- Emergency contact routes from app2.py ---
@app.post("/emergency_contacts/", response_model=EmergencyContactResponse)
async def create_emergency_contact(
    contact: EmergencyContactCreate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    contact_user_id = contact.user_id or current_user_id
    if current_user_id != contact_user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBUser).filter(DBUser.id == contact_user_id))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    result2 = await db.execute(select(DBEmergencyContact).filter(DBEmergencyContact.user_id == contact_user_id))
    existing_result = result2.scalars().all()
    if len(existing_result) >= 3:
        raise HTTPException(status_code=400, detail="Maximum of 3 emergency contacts allowed per user")

    result3 = await db.execute(
        select(DBEmergencyContact).filter(
            DBEmergencyContact.user_id == contact_user_id,
            DBEmergencyContact.contact_number == contact.contact_number,
        )
    )
    existing_result3 = result3.scalars().first()
    if existing_result3:
        raise HTTPException(status_code=400, detail="Contact number already exists for this user")

    new_contact = DBEmergencyContact(**contact.model_dump(exclude={"user_id"}), user_id=contact_user_id)
    db.add(new_contact)
    await db.commit()
    await db.refresh(new_contact)
    return new_contact


@app.post("/me/emergency-contacts", response_model=EmergencyContactResponse)
async def create_my_emergency_contact(
    contact: EmergencyContactCreate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await create_emergency_contact(contact, db, current_user_id)


@app.put("/emergency_contacts/contact_id/{contact_id}", response_model=EmergencyContactResponse)
async def update_emergency_contact(
    contact_id: UUID,
    updated_data: EmergencyContactUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(select(DBEmergencyContact).filter(DBEmergencyContact.contact_id == contact_id))
    contact = result.scalars().first()
    if not contact:
        raise HTTPException(status_code=404, detail="Emergency contact not found")
    if contact.user_id != current_user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    update_fields = updated_data.model_dump(exclude_unset=True)
    new_contact_number = update_fields.get("contact_number")
    if new_contact_number:
        result_dup = await db.execute(
            select(DBEmergencyContact).filter(
                DBEmergencyContact.user_id == current_user_id,
                DBEmergencyContact.contact_number == new_contact_number,
                DBEmergencyContact.contact_id != contact_id,
            )
        )
        if result_dup.scalars().first():
            raise HTTPException(status_code=400, detail="Contact number already exists for this user")

    for field, value in update_fields.items():
        setattr(contact, field, value)

    await db.commit()
    await db.refresh(contact)
    return contact


@app.put("/me/emergency-contacts/{contact_id}", response_model=EmergencyContactResponse)
async def update_my_emergency_contact(
    contact_id: UUID,
    updated_data: EmergencyContactUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await update_emergency_contact(contact_id, updated_data, db, current_user_id)


@app.get("/emergency_contacts/{user_id}", response_model=List[EmergencyContactResponse])
async def get_emergencycontacts(user_id: UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DBEmergencyContact)
        .filter(DBEmergencyContact.user_id == user_id)
        .order_by(DBEmergencyContact.priority_order)
    )
    contacts = result.scalars().all()
    if not contacts:
        raise HTTPException(status_code=404, detail="Emergency contacts not found")
    return contacts


@app.get("/me/emergency-contacts", response_model=List[EmergencyContactResponse])
async def get_my_emergency_contacts(
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(
        select(DBEmergencyContact)
        .filter(DBEmergencyContact.user_id == current_user_id)
        .order_by(DBEmergencyContact.priority_order)
    )
    return result.scalars().all()


@app.delete("/emergency_contacts/{user_id}")
async def delete_emergency_contacts(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBEmergencyContact).filter(DBEmergencyContact.user_id == user_id))
    contacts = result.scalars().all()
    if not contacts:
        raise HTTPException(status_code=404, detail="Emergency contact not found")
    for contact in contacts:
        await db.delete(contact)
    await db.commit()
    return {"detail": "All Emergency contacts deleted successfully"}


@app.delete("/me/emergency-contacts/{contact_id}")
async def delete_my_emergency_contact(
    contact_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await delete_emergency_contact_by_id(contact_id, db, current_user_id)


@app.delete("/emergency_contacts/contact_id/{contact_id}")
async def delete_emergency_contact_by_id(
    contact_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(select(DBEmergencyContact).filter(DBEmergencyContact.contact_id == contact_id))
    contact = result.scalars().first()
    if not contact:
        raise HTTPException(status_code=404, detail="Emergency contact not found")
    if contact.user_id != current_user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")
    await db.delete(contact)
    await db.commit()
    return {"detail": "Emergency contact deleted successfully"}


# --- Insurance info routes from app2.py ---
@app.post("/insurance_info/", response_model=InsuranceInfoResponse)
async def create_insurance_info(
    info: InsuranceInfoCreate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    insurance_user_id = info.user_id or current_user_id
    if current_user_id != insurance_user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBUser).filter(DBUser.id == insurance_user_id))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="user not found")

    new_insurance_info = DBInsuranceInfo(**info.model_dump(exclude={"user_id"}), user_id=insurance_user_id)
    db.add(new_insurance_info)
    await db.commit()
    await db.refresh(new_insurance_info)
    return new_insurance_info


@app.post("/me/insurance-info", response_model=InsuranceInfoResponse)
async def create_my_insurance_info(
    info: InsuranceInfoCreate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await create_insurance_info(info, db, current_user_id)


@app.put("/insurance_info/{user_id}", response_model=InsuranceInfoResponse)
async def update_insurance_info(
    user_id: UUID,
    updated_data: InsuranceInfoUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBInsuranceInfo).filter(DBInsuranceInfo.user_id == user_id))
    info = result.scalars().first()
    if not info:
        return await create_insurance_info(
            InsuranceInfoCreate(
                user_id=user_id,
                insurance_type=updated_data.insurance_type or "",
                insurance_provider=updated_data.insurance_provider or "",
                insurance_policy_number=updated_data.insurance_policy_number or "",
                policy_holder_name=updated_data.policy_holder_name,
                coverage_type=updated_data.coverage_type,
                expiry_date=updated_data.expiry_date,
                coverage_amount=updated_data.coverage_amount,
                document_uri=updated_data.document_uri,
            ),
            db,
            current_user_id,
        )

    update_fields = updated_data.model_dump(exclude_unset=True)
    for field, value in update_fields.items():
        setattr(info, field, value)

    await db.commit()
    await db.refresh(info)
    return info


@app.put("/me/insurance-info/{insurance_id}", response_model=InsuranceInfoResponse)
async def update_my_insurance_info(
    insurance_id: UUID,
    updated_data: InsuranceInfoUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(select(DBInsuranceInfo).filter(DBInsuranceInfo.insurance_id == insurance_id))
    info = result.scalars().first()
    if not info:
        raise HTTPException(status_code=404, detail="Insurance info not found")
    if info.user_id != current_user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    update_fields = updated_data.model_dump(exclude_unset=True)
    for field, value in update_fields.items():
        setattr(info, field, value)

    await db.commit()
    await db.refresh(info)
    return info


@app.get("/insurance_info/{user_id}", response_model=List[InsuranceInfoResponse])
async def get_insurance_info(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBInsuranceInfo).filter(DBInsuranceInfo.user_id == user_id))
    return result.scalars().all()


@app.get("/me/insurance-info", response_model=List[InsuranceInfoResponse])
async def get_my_insurance_info(
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(select(DBInsuranceInfo).filter(DBInsuranceInfo.user_id == current_user_id))
    return result.scalars().all()


@app.get("/insurance_info/insurance_id/{insurance_id}", response_model=InsuranceInfoResponse)
async def get_insurance_info_by_id(
    insurance_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(select(DBInsuranceInfo).filter(DBInsuranceInfo.insurance_id == insurance_id))
    info = result.scalars().first()
    if not info:
        raise HTTPException(status_code=404, detail="Insurance info not found")
    if info.user_id != current_user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")
    return info


@app.delete("/insurance_info/{user_id}")
async def delete_insurance_info(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBInsuranceInfo).filter(DBInsuranceInfo.user_id == user_id))
    infos = result.scalars().all()
    if not infos:
        raise HTTPException(status_code=404, detail="Insurance info not found")
    for info in infos:
        await db.delete(info)
    await db.commit()
    return {"detail": "Insurance info deleted successfully"}


@app.delete("/me/insurance-info/{insurance_id}")
async def delete_my_insurance_info(
    insurance_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await delete_insurance_info_by_id(insurance_id, db, current_user_id)


@app.delete("/insurance_info/insurance_id/{insurance_id}")
async def delete_insurance_info_by_id(
    insurance_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(select(DBInsuranceInfo).filter(DBInsuranceInfo.insurance_id == insurance_id))
    info = result.scalars().first()
    if not info:
        raise HTTPException(status_code=404, detail="Insurance info not found")
    if info.user_id != current_user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")
    await db.delete(info)
    await db.commit()
    return {"detail": "Insurance info deleted successfully"}


@app.get("/me/insurance-claims", response_model=List[InsuranceClaimResponse])
async def get_my_insurance_claims(
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(select(DBInsuranceClaim).filter(DBInsuranceClaim.user_id == current_user_id))
    claims = result.scalars().all()
    return sorted(claims, key=lambda claim: claim.submitted_at, reverse=True)


@app.post("/me/insurance-claims", response_model=InsuranceClaimResponse)
async def create_my_insurance_claim(
    claim: InsuranceClaimCreate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    new_claim = DBInsuranceClaim(
        user_id=current_user_id,
        title=claim.title,
        amount=claim.amount,
        description=claim.description,
        status="In Review",
        submitted_at=datetime.now(timezone.utc).isoformat(),
    )
    db.add(new_claim)
    await db.commit()
    await db.refresh(new_claim)
    return new_claim


# --- Medical info routes from app2.py ---
@app.post("/medical_info/", response_model=MedicalInfoResponse)
async def create_medical_info(
    info: MedicalInfoCreate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    medical_user_id = info.user_id or current_user_id
    if current_user_id != medical_user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBUser).filter(DBUser.id == medical_user_id))
    if not result.scalars().first():
        raise HTTPException(status_code=404, detail="User not found")

    existing = await db.execute(select(DBMedicalInfo).filter(DBMedicalInfo.user_id == medical_user_id))
    current = existing.scalars().first()
    if current:
        update_fields = info.model_dump(exclude_unset=True, exclude={"user_id"})
        for field, value in update_fields.items():
            setattr(current, field, value)
        await db.commit()
        await db.refresh(current)
        return current

    new_medical_info = DBMedicalInfo(**info.model_dump(exclude={"user_id"}), user_id=medical_user_id)
    db.add(new_medical_info)
    await db.commit()
    await db.refresh(new_medical_info)
    return new_medical_info


@app.post("/me/medical-info", response_model=MedicalInfoResponse)
async def create_my_medical_info(
    info: MedicalInfoCreate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await create_medical_info(info, db, current_user_id)


@app.put("/medical_info/{user_id}", response_model=MedicalInfoResponse)
async def update_medical_info(
    user_id: UUID,
    updated_data: MedicalInfoUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBMedicalInfo).filter(DBMedicalInfo.user_id == user_id))
    medical_info = result.scalars().first()
    if not medical_info:
        return await create_medical_info(
            MedicalInfoCreate(
                user_id=user_id,
                bloodGroup=updated_data.bloodGroup or "",
                allergies=updated_data.allergies or "",
                chronicConditions=updated_data.chronicConditions or "",
                currentmedications=updated_data.currentmedications or "",
            ),
            db,
            current_user_id,
        )

    update_fields = updated_data.model_dump(exclude_unset=True)
    for field, value in update_fields.items():
        setattr(medical_info, field, value)

    await db.commit()
    await db.refresh(medical_info)
    return medical_info


@app.put("/me/medical-info", response_model=MedicalInfoResponse)
async def update_my_medical_info(
    updated_data: MedicalInfoUpdate,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await update_medical_info(current_user_id, updated_data, db, current_user_id)


@app.get("/medical_info/{user_id}", response_model=List[MedicalInfoResponse])
async def get_medical_info(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBMedicalInfo).filter(DBMedicalInfo.user_id == user_id))
    return result.scalars().all()


@app.get("/me/medical-info", response_model=List[MedicalInfoResponse])
async def get_my_medical_info(
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    result = await db.execute(select(DBMedicalInfo).filter(DBMedicalInfo.user_id == current_user_id))
    return result.scalars().all()


@app.delete("/medical_info/{user_id}")
async def delete_medical_info(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    if current_user_id != user_id:
        raise HTTPException(status_code=403, detail="FORBIDDEN")

    result = await db.execute(select(DBMedicalInfo).filter(DBMedicalInfo.user_id == user_id))
    medical_infos = result.scalars().all()
    if not medical_infos:
        raise HTTPException(status_code=404, detail="Medical info not found")
    for medical_info in medical_infos:
        await db.delete(medical_info)
    await db.commit()
    return {"detail": "Medical info deleted successfully"}


@app.delete("/me/medical-info")
async def delete_my_medical_info(
    db: AsyncSession = Depends(get_db),
    current_user_id: UUID = Depends(get_user_id_from_bearer),
):
    return await delete_medical_info(current_user_id, db, current_user_id)


# --- Auth routes from app.py ---
@app.post("/auth/register")
async def email_register(data: EmailRegisterRequest, db: AsyncSession = Depends(get_db)):
    normalized_phone = normalize_phone_number(f"{data.dialCode}{data.phone}")
    email_check = await db.execute(select(DBUser).filter(DBUser.email == data.email))
    if email_check.scalars().first():
        raise HTTPException(status_code=409, detail="EMAIL_ALREADY_REGISTERED")

    username_check = await db.execute(select(DBUser).filter(DBUser.username == data.username))
    if username_check.scalars().first():
        raise HTTPException(status_code=409, detail="USERNAME_TAKEN")

    phone_check = await db.execute(select(DBUser).filter(DBUser.phone_number == normalized_phone))
    if phone_check.scalars().first():
        raise HTTPException(status_code=409, detail="PHONE_TAKEN")

    name_parts = data.fullName.strip().split(maxsplit=1)
    first_name = name_parts[0] if name_parts else data.username
    last_name = name_parts[1] if len(name_parts) > 1 else ""
    user = DBUser(
        username=data.username.strip(),
        email=str(data.email).strip().lower(),
        first_name=first_name,
        last_name=last_name,
        full_name=data.fullName.strip(),
        phone_number=normalized_phone,
        age=data.age,
        gender=data.gender,
        password_hashed=pwd_context.hash(data.password),
        country=data.country,
        state=data.state,
        city=data.city,
        area=data.area,
        is_complete=True,
    )
    db.add(user)
    try:
        await db.commit()
        await db.refresh(user)
    except IntegrityError:
        await db.rollback()
        logger.exception("Email registration conflict for email=%s", data.email)
        raise HTTPException(status_code=409, detail="REGISTER_CONFLICT")

    return await issue_auth_response(db, user, include_completion=True)


@app.post("/auth/google/register")
async def google_register(data: GoogleToken, db: AsyncSession = Depends(get_db)):
    google_user = verify_google_id_token(data.idToken)
    google_id = google_user["sub"]
    email = google_user["email"]

    existing_oauth = await db.execute(select(DBUser).filter(DBUser.oauth_id == google_id))
    if existing_oauth.scalars().first():
        raise HTTPException(409, detail="This email is registered, please try logging in instead.")

    existing_email = await db.execute(select(DBUser).filter(DBUser.email == email))
    if existing_email.scalars().first():
        raise HTTPException(409, detail="EMAIL_ALREADY_REGISTERED")

    user = DBUser(
        username=email,
        email=email,
        first_name=google_user.get("given_name", ""),
        last_name=google_user.get("family_name", ""),
        phone_number=f"G-{google_id[:8]}",
        oauth_provider="google",
        oauth_id=google_id,
    )
    db.add(user)
    try:
        await db.commit()
        await db.refresh(user)
    except IntegrityError:
        await db.rollback()
        logger.exception("Google registration conflict for email=%s", email)
        raise HTTPException(status_code=409, detail="GOOGLE_ACCOUNT_CONFLICT")

    return await issue_auth_response(db, user)


@app.post("/auth/complete-profile")
async def complete_profile(
    data: CompleteProfileRequest,
    db: AsyncSession = Depends(get_db),
    authorization: str = Header(default=None),
):
    user_id = None

    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ")[1]
        try:
            payload = decode_token(token)
            user_id = payload.get("sub")
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="TOKEN_EXPIRED")
        except Exception:
            raise HTTPException(status_code=401, detail="INVALID_TOKEN")

    if not user_id:
        raise HTTPException(status_code=401, detail="UNAUTHORIZED")

    result = await db.execute(select(DBUser).filter(DBUser.id == UUID(user_id)))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")

    username_check = await db.execute(
        select(DBUser).filter(
            DBUser.username == data.username,
            DBUser.id != UUID(user_id),
        )
    )
    if username_check.scalars().first():
        raise HTTPException(status_code=409, detail="USERNAME_TAKEN")

    requested_phone = normalize_phone_number(f"{data.dialCode}{data.phone}")
    phone_check = await db.execute(
        select(DBUser).filter(
            DBUser.phone_number == requested_phone,
            DBUser.id != UUID(user_id),
        )
    )
    if phone_check.scalars().first():
        raise HTTPException(status_code=409, detail="PHONE_TAKEN")

    await require_verified_phone_otp(db, user.id, requested_phone)

    user.username = data.username
    user.full_name = data.fullName
    user.age = data.age
    user.gender = data.gender
    user.phone_number = requested_phone
    user.country = data.country
    user.state = data.state
    user.city = data.city
    user.area = data.area
    if data.password and data.password.strip():
        user.password_hashed = pwd_context.hash(data.password.strip())
    user.is_complete = True
    await db.commit()

    return {"detail": "PROFILE_COMPLETE"}


@app.post("/auth/refresh")
async def refresh_token(data: RefreshTokenRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DBRefreshToken).filter(
            DBRefreshToken.token == data.refreshToken,
            DBRefreshToken.revoked == False,
        )
    )
    stored = result.scalars().first()
    if not stored:
        raise HTTPException(status_code=401, detail="REFRESH_TOKEN_INVALID")

    try:
        payload = decode_token(data.refreshToken)
        user_id = payload.get("sub")
    except jwt.ExpiredSignatureError:
        stored.revoked = True
        await db.commit()
        raise HTTPException(status_code=401, detail="REFRESH_TOKEN_EXPIRED")
    except Exception:
        raise HTTPException(status_code=401, detail="REFRESH_TOKEN_INVALID")

    if not user_id:
        raise HTTPException(status_code=401, detail="REFRESH_TOKEN_INVALID")

    user_result = await db.execute(select(DBUser).filter(DBUser.id == UUID(user_id)))
    user = user_result.scalars().first()
    if not user:
        stored.revoked = True
        await db.commit()
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")

    stored.revoked = True
    return await issue_auth_response(db, user)


@app.post("/auth/google/login")
async def google_login(data: GoogleToken, db: AsyncSession = Depends(get_db)):
    google_user = verify_google_id_token(data.idToken)
    google_id = google_user["sub"]
    result = await db.execute(select(DBUser).filter(DBUser.oauth_id == google_id))
    user = result.scalars().first()

    if not user:
        email = google_user.get("email")
        if email:
            email_result = await db.execute(select(DBUser).filter(DBUser.email == email))
            if email_result.scalars().first():
                raise HTTPException(status_code=409, detail="EMAIL_REGISTERED_WITH_DIFFERENT_PROVIDER")
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")

    return await issue_auth_response(db, user, include_completion=True)


@app.post("/auth/validate")
async def validate_session(data: RefreshTokenRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(DBRefreshToken).filter(
            DBRefreshToken.token == data.refreshToken,
            DBRefreshToken.revoked == False,
        )
    )
    stored = result.scalars().first()
    if not stored:
        raise HTTPException(status_code=401, detail="REFRESH_TOKEN_INVALID")

    try:
        payload = decode_token(data.refreshToken)
        user_id = payload.get("sub")
    except jwt.ExpiredSignatureError:
        stored.revoked = True
        await db.commit()
        raise HTTPException(status_code=401, detail="REFRESH_TOKEN_EXPIRED")
    except Exception:
        raise HTTPException(status_code=401, detail="REFRESH_TOKEN_INVALID")

    user_result = await db.execute(select(DBUser).filter(DBUser.id == UUID(user_id)))
    user = user_result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")

    stored.revoked = True
    return await issue_auth_response(db, user, include_completion=True)


@app.post("/auth/login")
async def email_login(data: EmailLoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DBUser).filter(DBUser.email == data.email))
    user = result.scalars().first()

    if not user:
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")

    if not user.is_complete:
        raise HTTPException(status_code=403, detail="PROFILE_INCOMPLETE")

    if not user.password_hashed:
        raise HTTPException(status_code=400, detail="USE_GOOGLE_LOGIN")

    if not pwd_context.verify(data.password, user.password_hashed):
        raise HTTPException(status_code=401, detail="INVALID_PASSWORD")

    return await issue_auth_response(db, user, include_completion=True)
