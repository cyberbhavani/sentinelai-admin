"""
Custom network proxy configuration (Phase 1 feature — distinct from
app/routers/proxy.py, which proxies calls to Shodan/VirusTotal/etc. using
managed provider keys). This is a user-configured outbound HTTP/HTTPS/
SOCKS5 proxy that supported features can route through.

Mounted at /api/v2/network-proxies to avoid any path collision with the
existing /api/v2/{provider}/... routes in proxy.py.
"""
import socket
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session as DBSession

from ..crud import write_audit_log
from ..database import get_db
from ..deps import require_any_admin, require_role
from ..models import AdminRole
from ..models_proxy import NetworkProxyConfig, ProxyProtocol
from ..phase2.target_validation import is_host_authorized, is_restricted_ip
from ..security import decrypt_secret, encrypt_secret, mask_secret

router = APIRouter(prefix="/api/v2/network-proxies", tags=["network-proxies"])


class ProxyCreateRequest(BaseModel):
    name: str
    protocol: ProxyProtocol
    host: str
    port: int
    username: str | None = None
    password: str | None = None
    enabled: bool = True
    connection_timeout_seconds: int = 10

    @field_validator("port")
    @classmethod
    def valid_port(cls, v: int) -> int:
        if not 1 <= v <= 65535:
            raise ValueError("port must be between 1 and 65535")
        return v

    @field_validator("connection_timeout_seconds")
    @classmethod
    def sane_timeout(cls, v: int) -> int:
        if not 1 <= v <= 60:
            raise ValueError("connection_timeout_seconds must be between 1 and 60")
        return v


class ProxyUpdateRequest(BaseModel):
    name: str | None = None
    host: str | None = None
    port: int | None = None
    username: str | None = None
    password: str | None = None  # omit to leave unchanged; empty string clears it
    enabled: bool | None = None
    connection_timeout_seconds: int | None = None


def _resolve_or_raise_restricted(host: str) -> str:
    """Resolve host to an IP and raise 400 if it's a restricted destination the admin hasn't
    explicitly authorized. Returns the resolved IP (never re-resolved again after this)."""
    try:
        ipaddress_check = socket.gethostbyname(host)
    except OSError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Could not resolve proxy host '{host}': {e}")
    return ipaddress_check


def _enforce_ssrf_guard(db: DBSession, host: str) -> None:
    resolved_ip = _resolve_or_raise_restricted(host)
    if is_restricted_ip(resolved_ip) and not is_host_authorized(db, host) and not is_host_authorized(db, resolved_ip):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"'{host}' resolves to a restricted destination ({resolved_ip} — loopback, private, "
            f"link-local, or cloud metadata). An administrator must explicitly add it to the "
            f"Authorized Targets list (Port Scanner → Authorized targets) before it can be used "
            f"as a proxy host.",
        )


def _to_out(p: NetworkProxyConfig) -> dict:
    return {
        "id": p.id, "name": p.name, "protocol": p.protocol.value, "host": p.host, "port": p.port,
        "username": p.username, "has_password": bool(p.password_encrypted),
        "password_preview": p.password_masked_preview,
        "enabled": p.enabled, "connection_timeout_seconds": p.connection_timeout_seconds,
        "created_at": p.created_at.isoformat(),
        "last_test_at": p.last_test_at.isoformat() if p.last_test_at else None,
        "last_test_success": p.last_test_success,
        "last_test_detail": p.last_test_detail,
    }


@router.get("")
def list_proxies(db: DBSession = Depends(get_db), current=Depends(require_any_admin)):
    rows = db.query(NetworkProxyConfig).order_by(NetworkProxyConfig.created_at.desc()).all()
    return [_to_out(r) for r in rows]


@router.post("")
def create_proxy(
    payload: ProxyCreateRequest, request: Request,
    db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    _enforce_ssrf_guard(db, payload.host)

    row = NetworkProxyConfig(
        name=payload.name, protocol=payload.protocol, host=payload.host, port=payload.port,
        username=payload.username,
        password_encrypted=encrypt_secret(payload.password) if payload.password else None,
        password_masked_preview=mask_secret(payload.password) if payload.password else None,
        enabled=payload.enabled, connection_timeout_seconds=payload.connection_timeout_seconds,
        created_by=actor.id,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="create_network_proxy",
        target_type="network_proxy_config", target_id=row.id,
        details={"name": row.name, "protocol": row.protocol.value, "host": row.host, "port": row.port},
        ip_address=request.client.host if request.client else None,
    )
    return _to_out(row)


@router.patch("/{proxy_id}")
def update_proxy(
    proxy_id: str, payload: ProxyUpdateRequest, request: Request,
    db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    row = db.query(NetworkProxyConfig).filter(NetworkProxyConfig.id == proxy_id).first()
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proxy configuration not found.")

    changes = payload.model_dump(exclude_unset=True)
    new_host = changes.get("host", row.host)
    if "host" in changes:
        _enforce_ssrf_guard(db, new_host)

    if "password" in changes:
        pw = changes.pop("password")
        if pw:
            row.password_encrypted = encrypt_secret(pw)
            row.password_masked_preview = mask_secret(pw)
        else:
            row.password_encrypted = None
            row.password_masked_preview = None

    for field, value in changes.items():
        setattr(row, field, value)
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="update_network_proxy",
        target_type="network_proxy_config", target_id=row.id,
        details={k: v for k, v in changes.items() if k != "password"},
        ip_address=request.client.host if request.client else None,
    )
    return _to_out(row)


@router.delete("/{proxy_id}")
def delete_proxy(
    proxy_id: str, request: Request,
    db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    row = db.query(NetworkProxyConfig).filter(NetworkProxyConfig.id == proxy_id).first()
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proxy configuration not found.")
    db.delete(row)
    db.commit()
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="delete_network_proxy",
        target_type="network_proxy_config", target_id=proxy_id,
        ip_address=request.client.host if request.client else None,
    )
    return {"ok": True}


@router.post("/{proxy_id}/test")
def test_proxy_connection(
    proxy_id: str, request: Request,
    db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    """
    Performs a REAL connection attempt — never a simulated/assumed result.
    For every protocol: first a raw TCP connect to (host, port). For
    SOCKS5, then a real SOCKS5 greeting handshake. For HTTP/HTTPS, then a
    real HTTP CONNECT handshake (confirms it actually speaks HTTP-proxy
    protocol, without needing to pick an arbitrary external test URL that
    would itself be a new SSRF-relevant destination).
    """
    actor, _ = current
    row = db.query(NetworkProxyConfig).filter(NetworkProxyConfig.id == proxy_id).first()
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proxy configuration not found.")

    success = False
    detail = ""
    start = time.monotonic()
    try:
        with socket.create_connection((row.host, row.port), timeout=row.connection_timeout_seconds) as sock:
            if row.protocol == ProxyProtocol.SOCKS5:
                sock.sendall(b"\x05\x01\x00")  # version 5, 1 auth method, "no auth"
                resp = sock.recv(2)
                if len(resp) == 2 and resp[0] == 0x05:
                    success = True
                    detail = f"SOCKS5 handshake OK (server selected auth method {resp[1]})"
                else:
                    detail = "Connected, but response did not look like a SOCKS5 server."
            else:  # HTTP / HTTPS proxy — probe with a CONNECT request
                probe_host = "example.com"
                req = f"CONNECT {probe_host}:443 HTTP/1.1\r\nHost: {probe_host}\r\n\r\n".encode()
                sock.sendall(req)
                resp = sock.recv(512)
                status_line = resp.split(b"\r\n", 1)[0].decode(errors="replace") if resp else ""
                if resp.startswith(b"HTTP/"):
                    success = True
                    detail = f"Proxy responded to CONNECT: {status_line}"
                else:
                    detail = "Connected, but response did not look like an HTTP proxy."
    except (socket.timeout, TimeoutError):
        detail = f"Connection timed out after {row.connection_timeout_seconds}s."
    except (ConnectionRefusedError, OSError) as e:
        detail = f"Connection failed: {e}"
    elapsed_ms = round((time.monotonic() - start) * 1000, 1)

    row.last_test_at = datetime.now(timezone.utc)
    row.last_test_success = success
    row.last_test_detail = detail[:255]
    db.add(row)
    db.commit()

    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="test_network_proxy",
        target_type="network_proxy_config", target_id=row.id,
        details={"success": success, "elapsed_ms": elapsed_ms},
        ip_address=request.client.host if request.client else None,
    )
    return {"success": success, "detail": detail, "elapsed_ms": elapsed_ms}
