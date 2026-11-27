"""
Phase 2 — Network Port Scanner API.

Endpoint shape follows the brief's item 8 standardized schema. Uses HTTP
polling for status (GET /scans/{id}) rather than the old speculative
WebSocket + /api/v2/phase2/ingest contract the original sentinelai.html
Phase 2 UI shell expected — that contract belonged to a different,
never-implemented crawl/asset-graph feature with a fabricated-results
demo-mode fallback, which conflicts with this task's explicit "no demo
mode, no fabricated results" requirement. See IMPLEMENTATION_NOTES.md for
the full rationale.
"""
import asyncio
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session as DBSession

from ..crud import write_audit_log
from ..database import get_db
from ..deps import require_any_admin, require_csrf, require_role
from ..models import AdminRole, AuditLog, SecurityEvent
from ..models_phase2 import AuthorizedTarget, ScanJob, ScanProfile, ScanStatus, TargetPatternType
from ..phase2 import scan_service
from ..phase2.profiles import profile_descriptor, resolve_profile_config
from ..phase2.target_validation import (
    MAX_CIDR_HOSTS, TargetNotAuthorizedError, TargetValidationError, expand_cidr_hosts, validate_and_resolve,
)

router = APIRouter(prefix="/api/v2/phase2", tags=["phase2-port-scanner"])


# ─────────────────────────────── schemas ───────────────────────────────
class StartScanRequest(BaseModel):
    target: str
    profile: ScanProfile = ScanProfile.QUICK
    ports: str | None = None          # required when profile == custom
    timeout_seconds: float | None = None
    concurrency: int | None = None
    banner: bool = False
    version_detect: bool = False
    vuln_scan: bool = False

    @field_validator("target")
    @classmethod
    def not_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("target is required")
        return v.strip()


class AuthorizedTargetCreateRequest(BaseModel):
    pattern: str
    pattern_type: TargetPatternType
    note: str | None = None


def _job_to_response(job: ScanJob) -> dict:
    """The standardized schema from the brief, item 8 — built from real DB fields only."""
    duration = None
    if job.started_at and job.completed_at:
        duration = (job.completed_at - job.started_at).total_seconds()
    return {
        "scan_id": job.id,
        "status": job.status.value,
        "target": {"input": job.target_input, "resolved_addresses": job.resolved_addresses},
        "scan_configuration": {
            "profile": job.profile.value,
            "protocol": "tcp",
            "ports_requested": len(job.ports_requested),
            "timeout_seconds": job.timeout_seconds,
            "concurrency": job.concurrency,
        },
        "summary": {
            "ports_tested": job.ports_tested,
            "open": job.open_count,
            "closed": job.closed_count,
            "filtered_or_unknown": job.filtered_or_unknown_count,
            "errors": job.error_count,
        },
        "results": job.results,
        "timing": {
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            "duration_seconds": duration,
        },
        "errors": job.errors,
        "scanner_version": job.scanner_version,
    }


# ─────────────────────────────── profiles ───────────────────────────────
@router.get("/profiles")
def get_profiles(current=Depends(require_any_admin)):
    return {"profiles": profile_descriptor()}


# ─────────────────────────────── authorized targets ───────────────────────────────
@router.get("/authorized-targets")
def list_authorized_targets(db: DBSession = Depends(get_db), current=Depends(require_any_admin)):
    rows = db.query(AuthorizedTarget).order_by(AuthorizedTarget.created_at.desc()).all()
    return [
        {"id": r.id, "pattern": r.pattern, "pattern_type": r.pattern_type.value,
         "note": r.note, "is_active": r.is_active, "created_at": r.created_at.isoformat()}
        for r in rows
    ]


@router.post("/authorized-targets")
def create_authorized_target(
    payload: AuthorizedTargetCreateRequest, request: Request,
    db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    row = AuthorizedTarget(
        pattern=payload.pattern.strip(), pattern_type=payload.pattern_type,
        note=payload.note, added_by=actor.id,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="phase2_add_authorized_target",
        target_type="authorized_target", target_id=row.id,
        details={"pattern": row.pattern, "pattern_type": row.pattern_type.value},
        ip_address=request.client.host if request.client else None,
    )
    return {"id": row.id, "pattern": row.pattern, "pattern_type": row.pattern_type.value}


@router.delete("/authorized-targets/{target_id}")
def delete_authorized_target(
    target_id: str, request: Request,
    db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    row = db.query(AuthorizedTarget).filter(AuthorizedTarget.id == target_id).first()
    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Authorized target not found.")
    db.delete(row)
    db.commit()
    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="phase2_remove_authorized_target",
        target_type="authorized_target", target_id=target_id,
        ip_address=request.client.host if request.client else None,
    )
    return {"ok": True}


# ─────────────────────────────── scans ───────────────────────────────
@router.post("/scans")
async def start_scan(
    payload: StartScanRequest, request: Request,
    db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current

    try:
        resolved = validate_and_resolve(db, payload.target)
    except TargetValidationError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    except TargetNotAuthorizedError as e:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(e))

    from ..phase2.profiles import MAX_CONCURRENT_SCANS_PER_ADMIN
    if scan_service.count_active_scans_for_admin(db, actor.id) >= MAX_CONCURRENT_SCANS_PER_ADMIN:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"You already have {MAX_CONCURRENT_SCANS_PER_ADMIN} scan(s) queued or running — "
            f"wait for one to finish or cancel it before starting another.",
        )

    try:
        ports, timeout_seconds, concurrency = resolve_profile_config(
            payload.profile, payload.ports, payload.timeout_seconds, payload.concurrency,
        )
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))

    hosts = expand_cidr_hosts(resolved.cidr) if resolved.is_cidr else [resolved.resolved_ip]
    if resolved.is_cidr and len(hosts) > MAX_CIDR_HOSTS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Resolved host count exceeds the cap of {MAX_CIDR_HOSTS}.")

    job = ScanJob(
        requested_by=actor.id,
        target_input=resolved.input_str,
        resolved_addresses=hosts,
        profile=payload.profile,
        ports_requested=ports,
        timeout_seconds=timeout_seconds,
        concurrency=concurrency,
        banner=payload.banner,
        version_detect=payload.version_detect,
        vuln_scan=payload.vuln_scan,
        status=ScanStatus.QUEUED,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="phase2_scan_started",
        target_type="scan_job", target_id=job.id,
        details={"target": resolved.input_str, "profile": payload.profile.value, "ports_count": len(ports)},
        ip_address=request.client.host if request.client else None,
    )

    asyncio.create_task(asyncio.to_thread(scan_service.run_scan_job_sync, job.id))

    return _job_to_response(job)


@router.get("/scans")
def list_scans(
    db: DBSession = Depends(get_db), current=Depends(require_any_admin),
    page: int = 1, page_size: int = 25,
):
    actor, _ = current
    q = db.query(ScanJob)
    if actor.role != AdminRole.SUPER_ADMIN:
        q = q.filter(ScanJob.requested_by == actor.id)
    total = q.count()
    rows = q.order_by(ScanJob.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_job_to_response(r) for r in rows], "total": total, "page": page, "page_size": page_size}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, db: DBSession = Depends(get_db), current=Depends(require_any_admin)):
    actor, _ = current
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found.")
    if actor.role != AdminRole.SUPER_ADMIN and job.requested_by != actor.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You can only view your own scans.")
    return _job_to_response(job)


@router.get("/scans/{scan_id}/results")
def get_scan_results(scan_id: str, db: DBSession = Depends(get_db), current=Depends(require_any_admin)):
    # Same payload as GET /scans/{id} today — kept as a separate route per the brief's item 9
    # ("Retrieve scan results" listed as its own operation) so a client can poll status
    # lightly and fetch full results only when it actually wants them, without a contract change
    # if status and results ever need to diverge later.
    return get_scan(scan_id, db, current)


@router.get("/scans/{scan_id}/export")
def export_scan_json(scan_id: str, db: DBSession = Depends(get_db), current=Depends(require_any_admin)):
    """Explicit 'export' operation (brief item 11) — same standardized JSON payload as
    GET /scans/{id}, kept as its own named route so the API surface matches what was asked
    for even though the content is identical today."""
    return get_scan(scan_id, db, current)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(
    scan_id: str, request: Request,
    db: DBSession = Depends(get_db), current=Depends(require_role(AdminRole.SUPER_ADMIN, AdminRole.ADMIN)),
):
    actor, _ = current
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found.")
    if actor.role != AdminRole.SUPER_ADMIN and job.requested_by != actor.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You can only cancel your own scans.")
    if job.status not in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        return _job_to_response(job)  # already finished — cancelling is a no-op, not an error

    job.cancel_requested = True
    db.add(job)
    db.commit()
    scan_service.request_cancel(scan_id)

    write_audit_log(
        db, admin_id=actor.id, admin_username=actor.username, action="phase2_scan_cancel_requested",
        target_type="scan_job", target_id=scan_id, ip_address=request.client.host if request.client else None,
    )
    db.refresh(job)
    return _job_to_response(job)


# ─────────────────────────────── live feed & asset intel ───────────────────────────────
# Both of these are views over data that already exists from real scans — never a
# separately-maintained "sample" dataset. See IMPLEMENTATION_NOTES.md for why the other
# tabs from the old UI (Tech Profile, API Inventory, Exposure, Rel. Graph) aren't here:
# they'd need scanning capabilities (web crawling, fingerprinting, a findings engine) that
# don't exist yet, and building fake versions would be exactly the fabrication this project
# has twice now been told not to do.

_SCAN_ID_IN_DESCRIPTION = re.compile(r"Phase 2 scan job ([0-9a-f-]{36}) failed")


def _extract_scan_id_from_description(description: str) -> str | None:
    m = _SCAN_ID_IN_DESCRIPTION.search(description or "")
    return m.group(1) if m else None


def _scoped_scan_job_ids(db: DBSession, actor) -> list[str] | None:
    """None means 'no filter' (Super Admin sees everything); otherwise the list of scan_job
    ids this admin owns, used to scope AuditLog/SecurityEvent entries that reference one."""
    if actor.role == AdminRole.SUPER_ADMIN:
        return None
    return [r.id for r in db.query(ScanJob.id).filter(ScanJob.requested_by == actor.id).all()]


@router.get("/live-feed")
def live_feed(
    db: DBSession = Depends(get_db), current=Depends(require_any_admin),
    limit: int = 50,
):
    actor, _ = current
    owned_ids = _scoped_scan_job_ids(db, actor)

    events: list[dict] = []

    audit_q = db.query(AuditLog).filter(AuditLog.action.like("phase2_%"))
    if owned_ids is not None:
        audit_q = audit_q.filter(AuditLog.target_id.in_(owned_ids) if owned_ids else False)
    for a in audit_q.order_by(AuditLog.timestamp.desc()).limit(limit).all():
        events.append({
            "type": a.action, "timestamp": a.timestamp.isoformat(), "severity": "info",
            "message": f"{a.action.replace('phase2_', '').replace('_', ' ')} — {a.admin_username}",
            "scan_id": a.target_id, "source": "audit_log",
        })

    # NOTE: SecurityEvent.related_key_id is an FK to api_keys, not scan_jobs — phase2 failure
    # events don't set it (there's no api key involved), so ownership here is determined by
    # parsing the scan_job id out of the event's own description text instead, which
    # write_scan_failed_event() below formats specifically to make that possible.
    sec_q = db.query(SecurityEvent).filter(SecurityEvent.event_type.like("phase2_%"))
    for s in sec_q.order_by(SecurityEvent.timestamp.desc()).limit(limit).all():
        parsed_scan_id = _extract_scan_id_from_description(s.description)
        if owned_ids is not None and parsed_scan_id not in (owned_ids or []):
            continue
        events.append({
            "type": s.event_type, "timestamp": s.timestamp.isoformat(), "severity": s.severity.value,
            "message": s.description, "scan_id": parsed_scan_id, "source": "security_event",
        })

    # Real "port discovered" / "service detected" events, synthesized from the actual open-port
    # results already stored on recent scans (each result already carries a real identified_at
    # timestamp from when the scanner observed it) — not a separate fabricated feed.
    job_q = db.query(ScanJob)
    if owned_ids is not None:
        job_q = job_q.filter(ScanJob.requested_by == actor.id)
    recent_jobs = job_q.order_by(ScanJob.created_at.desc()).limit(10).all()
    for job in recent_jobs:
        for r in (job.results or []):
            if r.get("state") != "open":
                continue
            events.append({
                "type": "service_detected" if r.get("service") else "port_discovered",
                "timestamp": r.get("identified_at"), "severity": "info",
                "message": f"{r['host']}:{r['port']} open" + (f" ({r['service']})" if r.get("service") else ""),
                "scan_id": job.id, "source": "scan_result",
            })

    events = [e for e in events if e["timestamp"]]
    events.sort(key=lambda e: e["timestamp"], reverse=True)
    return {"events": events[:limit]}


@router.get("/asset-intel")
def asset_intel(db: DBSession = Depends(get_db), current=Depends(require_any_admin)):
    actor, _ = current
    q = db.query(ScanJob)
    if actor.role != AdminRole.SUPER_ADMIN:
        q = q.filter(ScanJob.requested_by == actor.id)
    jobs = q.order_by(ScanJob.created_at.asc()).all()

    assets: dict[str, dict] = {}
    for job in jobs:
        touched_at = (job.completed_at or job.started_at or job.created_at).isoformat()
        for host in (job.resolved_addresses or []):
            a = assets.setdefault(host, {
                "host": host, "scan_ids": [], "open_ports": {}, "last_seen": touched_at,
            })
            if job.id not in a["scan_ids"]:
                a["scan_ids"].append(job.id)
            if touched_at > a["last_seen"]:
                a["last_seen"] = touched_at
        for r in (job.results or []):
            if r.get("state") != "open":
                continue
            a = assets.setdefault(r["host"], {
                "host": r["host"], "scan_ids": [], "open_ports": {}, "last_seen": touched_at,
            })
            a["open_ports"][str(r["port"])] = {
                "service": r.get("service"), "version": r.get("version"), "banner": r.get("banner"),
            }

    out = []
    for a in assets.values():
        out.append({
            "host": a["host"], "scan_count": len(a["scan_ids"]), "scan_ids": a["scan_ids"],
            "discovered_ports": a["open_ports"], "last_seen": a["last_seen"],
        })
    out.sort(key=lambda x: x["last_seen"], reverse=True)
    return {"assets": out}
    return _job_to_response(job)
