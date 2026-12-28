"""Authentication routes: registration, login, refresh rotation, logout, and profile."""

import uuid
import secrets
from datetime import datetime, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_active_user
from app.core.config import settings
from app.core.rate_limit import rate_limit_auth
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    evaluate_password_strength,
    get_password_hash,
    hash_token,
    verify_password,
)
from app.database.session import get_db
from app.models.audit_log import AuditStatus
from app.models.email_otp import EmailOtpChallenge
from app.models.user import RefreshToken, User
from app.schemas.auth import (
    AuthResponse,
    EmailOtpVerify,
    LogoutRequest,
    PasswordEvaluationRequest,
    PasswordEvaluationResponse,
    RefreshTokenRequest,
    TokenPairResponse,
    TwoFactorUpdate,
    UserCreate,
    UserLogin,
    UserResponse,
)
from app.services.audit import extract_client_info, record_audit_event
from app.services.email_otp import generate_email_otp, otp_expiry, send_email_otp

router = APIRouter(prefix="/auth", tags=["auth"])


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _issue_token_pair(
    db: Session,
    user: User,
    request: Request,
    family_id: str | None = None,
    mfa_verified: bool = False,
) -> tuple[TokenPairResponse, str]:
    access_token = create_access_token(
        subject=user.uuid,
        extra_claims={"mfa_verified": mfa_verified},
    )
    raw_refresh, jti, resolved_family, expires_at = create_refresh_token(
        subject=user.uuid,
        family_id=family_id,
    )
    ip_address, user_agent = extract_client_info(request)
    db.add(
        RefreshToken(
            user_id=user.id,
            jti=jti,
            token_hash=hash_token(raw_refresh),
            family_id=resolved_family,
            mfa_verified=mfa_verified,
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    )
    user.last_login_at = datetime.now(timezone.utc)
    pair = TokenPairResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )
    return pair, jti


def _authenticate_user(db: Session, email: str, password: str, request: Request) -> User:
    normalized_email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is None or not verify_password(password, user.hashed_password):
        record_audit_event(
            db,
            action="auth.login.failed",
            resource_type="user",
            actor_user=user,
            actor_email=normalized_email,
            status=AuditStatus.FAILURE,
            request=request,
            details={"reason": "invalid_credentials"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        record_audit_event(
            db,
            action="auth.login.denied",
            resource_type="user",
            actor_user=user,
            status=AuditStatus.DENIED,
            request=request,
            details={"reason": "inactive_account"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user account",
        )
    return user


def _consume_pending_challenges(db: Session, user_id: int, now: datetime) -> None:
    """Invalidate every outstanding OTP challenge for a user."""
    db.execute(
        update(EmailOtpChallenge)
        .where(
            EmailOtpChallenge.user_id == user_id,
            EmailOtpChallenge.consumed_at.is_(None),
        )
        .values(consumed_at=now)
    )


def _create_2fa_challenge(db: Session, user: User, request: Request) -> EmailOtpChallenge:
    code, code_hash = generate_email_otp()
    _consume_pending_challenges(db, user.id, datetime.now(timezone.utc))
    challenge = EmailOtpChallenge(
        user_id=user.id,
        code_hash=code_hash,
        expires_at=otp_expiry(),
    )
    db.add(challenge)
    db.flush()
    try:
        send_email_otp(user.email, code)
    except Exception as exc:
        db.rollback()
        record_audit_event(
            db,
            action="auth.two_factor.delivery_failed",
            resource_type="user",
            resource_id=str(user.uuid),
            actor_user=user,
            status=AuditStatus.FAILURE,
            request=request,
            details={"reason": "email_delivery_failed"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to send the verification code. Please try again.",
        ) from exc
    return challenge


def _auth_response(pair: TokenPairResponse) -> AuthResponse:
    return AuthResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        token_type=pair.token_type,
        expires_in=pair.expires_in,
    )


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_auth)],
)
def register(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    """Register a new user account."""
    normalized_email = payload.email.strip().lower()
    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists",
        )

    user = User(
        email=normalized_email,
        full_name=payload.full_name.strip() if payload.full_name else None,
        hashed_password=get_password_hash(payload.password),
    )
    db.add(user)
    db.flush()

    record_audit_event(
        db,
        action="auth.register",
        resource_type="user",
        resource_id=str(user.uuid),
        actor_user=user,
        request=request,
    )
    db.commit()
    db.refresh(user)
    return user


@router.post(
    "/login",
    response_model=AuthResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def login_form(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> AuthResponse:
    """Issue access and refresh tokens via OAuth2 password form credentials."""
    try:
        payload = UserLogin(email=form_data.username, password=form_data.password)
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid authentication input",
        ) from exc
    user = _authenticate_user(db, payload.email, payload.password, request)
    if user.two_factor_enabled:
        challenge = _create_2fa_challenge(db, user, request)
        db.commit()
        return AuthResponse(challenge_id=challenge.uuid, requires_2fa=True)
    pair, _jti = _issue_token_pair(db, user, request, mfa_verified=False)
    record_audit_event(
        db,
        action="auth.login.success",
        resource_type="user",
        resource_id=str(user.uuid),
        actor_user=user,
        request=request,
        details={"grant": "oauth2_form"},
    )
    db.commit()
    return _auth_response(pair)


@router.post(
    "/login/json",
    response_model=AuthResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def login_json(
    payload: UserLogin,
    request: Request,
    db: Session = Depends(get_db),
) -> AuthResponse:
    """Issue access and refresh tokens via JSON credentials."""
    user = _authenticate_user(db, payload.email, payload.password, request)
    if user.two_factor_enabled:
        challenge = _create_2fa_challenge(db, user, request)
        db.commit()
        return AuthResponse(challenge_id=challenge.uuid, requires_2fa=True)
    pair, _jti = _issue_token_pair(db, user, request, mfa_verified=False)
    record_audit_event(
        db,
        action="auth.login.success",
        resource_type="user",
        resource_id=str(user.uuid),
        actor_user=user,
        request=request,
        details={"grant": "json"},
    )
    db.commit()
    return _auth_response(pair)


@router.post(
    "/login/verify-otp",
    response_model=TokenPairResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def verify_email_otp(
    payload: EmailOtpVerify,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenPairResponse:
    """Verify a pending email OTP challenge and issue a session."""
    challenge = db.scalar(
        select(EmailOtpChallenge)
        .where(EmailOtpChallenge.uuid == payload.challenge_id)
        .with_for_update()
    )
    now = datetime.now(timezone.utc)
    if (
        challenge is None
        or challenge.consumed_at is not None
        or _ensure_utc(challenge.expires_at) <= now
        or challenge.attempts >= settings.EMAIL_OTP_MAX_ATTEMPTS
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="The verification challenge is invalid or expired",
        )

    challenge.attempts += 1
    if not secrets.compare_digest(challenge.code_hash, hash_token(payload.code)):
        if challenge.attempts >= settings.EMAIL_OTP_MAX_ATTEMPTS:
            challenge.consumed_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect verification code",
        )

    user = db.scalar(select(User).where(User.id == challenge.user_id))
    if user is None or not user.is_active or not user.two_factor_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="The verification challenge is no longer valid",
        )

    _consume_pending_challenges(db, user.id, now)
    challenge.consumed_at = now
    pair, _jti = _issue_token_pair(db, user, request, mfa_verified=True)
    record_audit_event(
        db,
        action="auth.login.two_factor_success",
        resource_type="user",
        resource_id=str(user.uuid),
        actor_user=user,
        request=request,
        details={"grant": "email_otp"},
    )
    db.commit()
    return pair


@router.post(
    "/evaluate-password",
    response_model=PasswordEvaluationResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def evaluate_password(payload: PasswordEvaluationRequest) -> PasswordEvaluationResponse:
    """Score password strength and return feedback without storing or logging it."""
    return PasswordEvaluationResponse(**evaluate_password_strength(payload.password))


@router.patch(
    "/2fa",
    response_model=UserResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def update_two_factor(
    payload: TwoFactorUpdate,
    request: Request,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
) -> User:
    """Enable or disable email OTP 2FA after password reauthentication."""
    if not verify_password(payload.password, current_user.hashed_password):
        record_audit_event(
            db,
            action="auth.two_factor.update_denied",
            resource_type="user",
            resource_id=str(current_user.uuid),
            actor_user=current_user,
            status=AuditStatus.DENIED,
            request=request,
            details={"reason": "invalid_password"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect password",
        )
    current_user.two_factor_enabled = payload.enabled
    if not payload.enabled:
        _consume_pending_challenges(db, current_user.id, datetime.now(timezone.utc))
    record_audit_event(
        db,
        action="auth.two_factor.updated",
        resource_type="user",
        resource_id=str(current_user.uuid),
        actor_user=current_user,
        request=request,
        details={"enabled": payload.enabled},
    )
    db.commit()
    db.refresh(current_user)
    return current_user


@router.post(
    "/refresh",
    response_model=TokenPairResponse,
    dependencies=[Depends(rate_limit_auth)],
)
def refresh_session(
    payload: RefreshTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenPairResponse:
    """Rotate a valid refresh token and detect potential token reuse."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
    )
    try:
        decoded = decode_token(payload.refresh_token, expected_type="refresh")
        user_uuid = uuid.UUID(str(decoded.get("sub")))
    except (jwt.InvalidTokenError, TypeError, ValueError) as exc:
        raise unauthorized from exc

    token_digest = hash_token(payload.refresh_token)
    record = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_digest))
    if record is None:
        raise unauthorized

    now = datetime.now(timezone.utc)
    if record.revoked_at is not None:
        # Token reuse detected: revoke the entire token family immediately.
        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.family_id == record.family_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        record_audit_event(
            db,
            action="auth.refresh.reuse_detected",
            resource_type="refresh_token",
            resource_id=str(record.uuid),
            status=AuditStatus.DENIED,
            actor_user=record.user,
            request=request,
            details={"family_id": record.family_id},
        )
        db.commit()
        raise unauthorized

    if _ensure_utc(record.expires_at) <= now:
        record.revoked_at = now
        db.commit()
        raise unauthorized

    user = db.scalar(select(User).where(User.id == record.user_id, User.uuid == user_uuid))
    if user is None or not user.is_active:
        raise unauthorized

    pair, new_jti = _issue_token_pair(
        db,
        user,
        request,
        family_id=record.family_id,
        mfa_verified=record.mfa_verified,
    )
    record.revoked_at = now
    record.replaced_by_jti = new_jti
    record_audit_event(
        db,
        action="auth.refresh",
        resource_type="user",
        resource_id=str(user.uuid),
        actor_user=user,
        request=request,
    )
    db.commit()
    return pair


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    payload: LogoutRequest | None = None,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
) -> Response:
    """Revoke the supplied refresh token (if any) and audit session sign-out."""
    if payload and payload.refresh_token:
        token_digest = hash_token(payload.refresh_token)
        record = db.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == token_digest,
                RefreshToken.user_id == current_user.id,
                RefreshToken.revoked_at.is_(None),
            )
        )
        if record is not None:
            record.revoked_at = datetime.now(timezone.utc)

    record_audit_event(
        db,
        action="auth.logout",
        resource_type="user",
        resource_id=str(current_user.uuid),
        actor_user=current_user,
        request=request,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserResponse)
def read_current_user(current_user: User = Depends(get_current_active_user)) -> User:
    """Return the authenticated user's profile."""
    return current_user
