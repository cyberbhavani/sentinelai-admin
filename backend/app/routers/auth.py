from datetime import datetime, timedelta, timezone

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session as DBSession

from ..config import get_settings
from ..crud import write_audit_log, write_security_event
from ..database import get_db
from ..deps import get_current_admin, require_csrf, require_role
from ..rate_limit import enforce_login_rate_limit
from ..models import AdminRole, AdminUser, Session as SessionModel, SeverityLevel
from ..schemas import AdminCreateRequest, AdminOut, LoginRequest
from ..security import (
    hash_password, new_csrf_token, new_session_token, verify_password,
)

router = APIRouter(prefix="/api/admin/auth", tags=["auth"])
settings = get_settings()


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    return (fwd.split(",")[0].strip() if fwd else request.client.host) if request.client else "unknown"


@router.post("/login")
def login(
    payload: LoginRequest, request: Request, response: Response, db: DBSession = Depends(get_db),
    _rl=Depends(enforce_login_rate_limit),
):
    ip = _client_ip(request)
    admin = db.query(AdminUser).filter(AdminUser.username == payload.username).first()

    # Constant-shape response whether or not the user exists, to avoid username enumeration.
    generic_error = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password.")

    if not admin:
        write_security_event(
            db, event_type="auth_failure", severity=SeverityLevel.LOW,
            description="Login attempt for unknown username.", source_ip=ip,
        )
        raise generic_error

    now = datetime.now(timezone.utc)
    if admin.locked_until:
        locked_until = admin.locked_until if admin.locked_until.tzinfo else admin.locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            write_security_event(
                db, event_type="auth_lockout", severity=SeverityLevel.MEDIUM,
                description=f"Login attempt on locked account '{admin.username}'.", source_ip=ip,
            )
            raise HTTPException(status.HTTP_423_LOCKED, f"Account locked until {locked_until.isoformat()}.")

    if not admin.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account is disabled.")

    if not verify_password(payload.password, admin.password_hash):
        admin.failed_login_count += 1
        if admin.failed_login_count >= settings.MAX_FAILED_LOGINS:
            admin.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
            write_security_event(
                db, event_type="auth_lockout", severity=SeverityLevel.HIGH,
                description=f"Account '{admin.username}' locked after {admin.failed_login_count} failed attempts.",
                source_ip=ip,
            )
        db.add(admin)
        db.commit()
        write_security_event(
            db, event_type="auth_failure", severity=SeverityLevel.LOW,
            description=f"Failed login for '{admin.username}'.", source_ip=ip,
        )
        raise generic_error

    if admin.mfa_enabled:
        if not payload.mfa_code:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "MFA code required.")
        from ..security import decrypt_secret
        totp = pyotp.TOTP(decrypt_secret(admin.mfa_secret_encrypted))
        if not totp.verify(payload.mfa_code, valid_window=1):
            write_security_event(
                db, event_type="mfa_failure", severity=SeverityLevel.MEDIUM,
                description=f"Invalid MFA code for '{admin.username}'.", source_ip=ip,
            )
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid MFA code.")

    # Success
    admin.failed_login_count = 0
    admin.locked_until = None
    admin.last_login_at = now
    admin.last_login_ip = ip
    db.add(admin)

    token = new_session_token()
    csrf_token = new_csrf_token()
    sess = SessionModel(
        id=token,
        admin_id=admin.id,
        csrf_token=csrf_token,
        expires_at=now + timedelta(minutes=settings.SESSION_TTL_MINUTES),
        ip_address=ip,
        user_agent=request.headers.get("user-agent", "")[:255],
    )
    db.add(sess)
    db.commit()

    response.set_cookie(
        settings.SESSION_COOKIE_NAME, token, httponly=True, secure=settings.COOKIE_SECURE,
        samesite="lax", max_age=settings.SESSION_TTL_MINUTES * 60, path="/",
    )
    # CSRF cookie is readable by JS by design (double-submit pattern) but still scoped/samesite.
    response.set_cookie(
        settings.CSRF_COOKIE_NAME, csrf_token, httponly=False, secure=settings.COOKIE_SECURE,
        samesite="lax", max_age=settings.SESSION_TTL_MINUTES * 60, path="/",
    )

    write_audit_log(
        db, admin_id=admin.id, admin_username=admin.username, action="login",
        target_type="admin_user", target_id=admin.id, ip_address=ip,
    )
    return {"ok": True, "admin": AdminOut.model_validate(admin)}


@router.post("/logout")
def logout(request: Request, response: Response, db: DBSession = Depends(get_db), current=Depends(require_csrf)):
    admin, sess = current
    sess.revoked = True
    db.add(sess)
    db.commit()
    response.delete_cookie(settings.SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(settings.CSRF_COOKIE_NAME, path="/")
    write_audit_log(db, admin_id=admin.id, admin_username=admin.username, action="logout")
    return {"ok": True}


@router.get("/me", response_model=AdminOut)
def me(current=Depends(get_current_admin)):
    admin, _ = current
    return admin


@router.post("/admins", response_model=AdminOut)
def create_admin(
    payload: AdminCreateRequest,
    request: Request,
    db: DBSession = Depends(get_db),
    current=Depends(require_role(AdminRole.SUPER_ADMIN)),
):
    """Only a Super Admin may create new administrator accounts."""
    actor, _ = current
    if db.query(AdminUser).filter(AdminUser.username == payload.username).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Username already exists.")
    admin = AdminUser(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=payload.role,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="create_admin",
        target_type="admin_user", target_id=admin.id, details={"role": payload.role.value},
        ip_address=_client_ip(request),
    )
    return admin


@router.get("/admins", response_model=list[AdminOut])
def list_admins(db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN))):
    return db.query(AdminUser).order_by(AdminUser.created_at.desc()).all()


@router.post("/mfa/enroll")
def enroll_mfa(db: DBSession = Depends(get_db), current=Depends(require_csrf)):
    admin, _ = current
    from ..security import encrypt_secret
    secret = pyotp.random_base32()
    admin.mfa_secret_encrypted = encrypt_secret(secret)
    admin.mfa_enabled = False  # not enabled until confirmed via /mfa/confirm
    db.add(admin)
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=admin.email, issuer_name="WebPwn Collective Admin")
    return {"secret": secret, "otpauth_uri": uri}


@router.post("/mfa/confirm")
def confirm_mfa(code: str, db: DBSession = Depends(get_db), current=Depends(require_csrf)):
    admin, _ = current
    if not admin.mfa_secret_encrypted:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No MFA enrollment in progress.")
    from ..security import decrypt_secret
    totp = pyotp.TOTP(decrypt_secret(admin.mfa_secret_encrypted))
    if not totp.verify(code, valid_window=1):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid code.")
    admin.mfa_enabled = True
    db.add(admin)
    db.commit()
    write_audit_log(db, admin_id=admin.id, admin_username=admin.username, action="mfa_enabled")
    return {"ok": True}
