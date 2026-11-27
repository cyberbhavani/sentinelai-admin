from datetime import datetime, timezone

from fastapi import Cookie, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session as DBSession

from .config import get_settings
from .database import get_db
from .models import AdminRole, AdminUser, Session as SessionModel
from .security import constant_time_eq

settings = get_settings()


def get_current_admin(
    request: Request,
    db: DBSession = Depends(get_db),
) -> tuple[AdminUser, SessionModel]:
    token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated.")

    sess = db.query(SessionModel).filter(SessionModel.id == token).first()
    if not sess or sess.revoked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session invalid or revoked.")

    expires_at = sess.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired.")

    admin = db.query(AdminUser).filter(AdminUser.id == sess.admin_id).first()
    if not admin or not admin.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Account disabled.")

    return admin, sess


def require_csrf(
    request: Request,
    x_csrf_token: str | None = Header(default=None),
    current=Depends(get_current_admin),
):
    """
    Double-submit CSRF check for any state-changing admin request. The
    session's csrf_token (bound server-side) must match the X-CSRF-Token
    header the client sends, which it reads from the non-HttpOnly CSRF cookie.
    """
    _, sess = current
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return current
    if not x_csrf_token or not constant_time_eq(x_csrf_token, sess.csrf_token):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or invalid.")
    return current


def require_role(*roles: AdminRole):
    def _checker(current=Depends(require_csrf)):
        admin, _ = current
        if admin.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions for this action.")
        return current
    return _checker


def require_any_admin(current=Depends(get_current_admin)):
    """Read-only access: any authenticated role (incl. auditor) may pass."""
    return current
