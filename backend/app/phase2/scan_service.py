"""
Scan orchestration. Calls directly into the vendored scanner_engine —
no mocks, no fabricated results, ever. Progress is persisted to the
ScanJob row after every batch, so a mid-scan GET reflects real completed
work, and cancellation is checked between batches so a cancel request
takes effect within one batch's worth of time instead of waiting for the
whole scan to finish.
"""
import logging
import threading
import time
from datetime import datetime, timezone

from sqlalchemy.orm import Session as DBSession

from ..crud import write_audit_log, write_security_event
from ..database import SessionLocal
from ..models import SeverityLevel
from ..models_phase2 import ScanJob, ScanStatus
from ..scanner_engine import scanner as scan_engine
from .profiles import MAX_SCAN_WALL_CLOCK_SECONDS

logger = logging.getLogger("phase2.scan_service")

# One real OS-level cancellation signal per in-flight job, keyed by job id.
# Deliberately process-local (not persisted) — cancel_requested on the DB
# row is the durable signal; this Event is just how the running thread
# notices it promptly without polling the DB from inside the hot loop.
_cancel_events: dict[str, threading.Event] = {}
_cancel_events_lock = threading.Lock()

# Caps total scanner threads in flight across the whole process, independent
# of any single job's own concurrency setting — protects the host running
# the backend from an admin accidentally launching many large scans at once.
_global_scan_slots = threading.Semaphore(5)

MAX_VULN_LOOKUPS_PER_SCAN = 20  # bounds wall-clock time; NVD unauthenticated is ~1 req/1.5s

# Batch size scales with the job's own concurrency instead of a fixed constant. A fixed
# BATCH_SIZE=100 silently wasted most of a high concurrency setting — e.g. concurrency=200
# only ever had 100 ports in flight at once, because scan_range_threaded's internal thread
# pool is capped at min(job.concurrency, len(batch)) and batches run strictly sequentially.
# This matters most for Full Scan (65,535 ports): at the old fixed batch size it needed ~656
# sequential batches: Full Scan at concurrency=200 now runs in ~328 sequential rounds, not
# a limiting factor if per-port timeout is near-instant (open/closed), and still comfortably
# inside MAX_SCAN_WALL_CLOCK_SECONDS even in the worst case where every port times out.
BATCH_MULTIPLIER = 3
MIN_BATCH_SIZE = 50
MAX_BATCH_SIZE = 1500  # cap so cancellation/progress checkpoints never go too long between updates


def _batch_size_for(concurrency: int) -> int:
    return max(MIN_BATCH_SIZE, min(MAX_BATCH_SIZE, concurrency * BATCH_MULTIPLIER))


def count_active_scans_for_admin(db: DBSession, admin_id: str) -> int:
    return db.query(ScanJob).filter(
        ScanJob.requested_by == admin_id,
        ScanJob.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
    ).count()


def request_cancel(job_id: str) -> None:
    with _cancel_events_lock:
        ev = _cancel_events.get(job_id)
    if ev:
        ev.set()


def _get_event(job_id: str) -> threading.Event:
    with _cancel_events_lock:
        ev = _cancel_events.setdefault(job_id, threading.Event())
    return ev


def _clear_event(job_id: str) -> None:
    with _cancel_events_lock:
        _cancel_events.pop(job_id, None)


def _classify_counts(results: dict[int, str]) -> tuple[int, int, int]:
    open_c = sum(1 for s in results.values() if s == "open")
    closed_c = sum(1 for s in results.values() if s == "closed")
    other_c = len(results) - open_c - closed_c
    return open_c, closed_c, other_c


def run_scan_job_sync(job_id: str) -> None:
    """
    The actual blocking work, run on a worker thread (the router schedules
    this via asyncio.to_thread so the event loop stays free). Owns its own
    DB session since it outlives the request that started it.
    """
    db = SessionLocal()
    cancel_event = _get_event(job_id)
    acquired_slot = False
    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            logger.error("run_scan_job_sync: job %s vanished before it could start", job_id)
            return

        _global_scan_slots.acquire()
        acquired_slot = True

        job.status = ScanStatus.RUNNING
        job.started_at = datetime.now(timezone.utc)
        db.add(job)
        db.commit()

        # The router already resolved the target (single IP, or every host in an authorized CIDR,
        # expanded and capped — see target_validation.py) and stored the final host list here, so
        # this module never re-resolves anything itself.
        hosts = job.resolved_addresses

        ports = job.ports_requested
        batch_size = _batch_size_for(job.concurrency)
        deadline = time.monotonic() + MAX_SCAN_WALL_CLOCK_SECONDS
        all_results: list[dict] = []
        errors: list[dict] = []
        ports_tested = 0
        open_count = 0
        closed_count = 0
        other_count = 0
        vuln_lookups_done = 0
        batches_done = 0
        # Full results (potentially tens of thousands of entries for a Full Scan) are only
        # written to the DB every FULL_RESULTS_WRITE_EVERY batches, not every single one —
        # re-serializing and writing a growing 65k-entry JSON blob after every ~600-port batch
        # would be real, needless write amplification. Lightweight counters (below) are still
        # updated and committed every batch, so a concurrent GET always sees live progress
        # numbers even when it doesn't yet see every individual result row.
        FULL_RESULTS_WRITE_EVERY = 5

        for host in hosts:
            if cancel_event.is_set() or time.monotonic() > deadline:
                break
            for batch_start in range(0, len(ports), batch_size):
                if cancel_event.is_set() or time.monotonic() > deadline:
                    break
                batch = ports[batch_start:batch_start + batch_size]
                try:
                    raw = scan_engine.scan_range_threaded(
                        host, batch, scan_engine.scan_port_connect,
                        timeout=job.timeout_seconds, max_workers=min(job.concurrency, len(batch)),
                    )
                except Exception as e:  # noqa: BLE001 — a batch failing must not kill the whole job
                    logger.warning("scan batch failed for %s: %s", host, e)
                    errors.append({"host": host, "ports": batch, "message": "Batch scan failed internally"})
                    ports_tested += len(batch)
                    continue

                for port, status in sorted(raw.items()):
                    entry = {
                        "host": host,
                        "port": port,
                        "protocol": "tcp",
                        "state": status,  # "open" | "closed" | "filtered" — scanner.py never invents a 4th
                        "service": scan_engine.get_service_name(port) if status == "open" else None,
                        "banner": None,
                        "version": None,
                        "vulns": [],
                        "evidence": "TCP connection established" if status == "open"
                                    else ("TCP RST received" if status == "closed" else "No response within timeout"),
                        "identified_at": datetime.now(timezone.utc).isoformat(),
                    }
                    if status == "open":
                        if job.banner:
                            entry["banner"] = scan_engine.grab_banner(host, port, timeout=job.timeout_seconds) or None
                        if job.version_detect:
                            svc = entry["service"] or ""
                            entry["version"] = scan_engine.detect_service_version(
                                host, port, svc, timeout=job.timeout_seconds) or None
                        if job.vuln_scan and vuln_lookups_done < MAX_VULN_LOOKUPS_PER_SCAN:
                            probe_str = entry["version"] or entry["banner"]
                            if probe_str:
                                try:
                                    from ..scanner_engine.vuln_analyzer import analyze_vulnerabilities
                                    entry["vulns"] = analyze_vulnerabilities(probe_str)
                                    vuln_lookups_done += 1
                                except Exception as e:  # noqa: BLE001
                                    logger.warning("vuln lookup failed for %s:%s — %s", host, port, e)
                    all_results.append(entry)

                ports_tested += len(batch)
                batches_done += 1
                batch_open, batch_closed, batch_other = _classify_counts(raw)
                open_count += batch_open
                closed_count += batch_closed
                other_count += batch_other

                # Lightweight counters: committed every batch, so progress is always live.
                job.ports_tested = ports_tested
                job.open_count = open_count
                job.closed_count = closed_count
                job.filtered_or_unknown_count = other_count
                job.errors = errors
                job.error_count = len(errors)

                # Full results list: written less often (see FULL_RESULTS_WRITE_EVERY above) to
                # avoid re-serializing a huge, ever-growing blob on every single batch.
                is_last_batch = (batch_start + batch_size >= len(ports)) and (host == hosts[-1])
                if batches_done % FULL_RESULTS_WRITE_EVERY == 0 or is_last_batch:
                    job.results = list(all_results)

                db.add(job)
                db.commit()

        # Safety net regardless of the throttled-write cadence above: whatever happens, the
        # final persisted results must be the complete, real list of everything actually scanned.
        job.results = all_results
        job.completed_at = datetime.now(timezone.utc)
        job.status = ScanStatus.CANCELLED if cancel_event.is_set() else ScanStatus.COMPLETED
        if not cancel_event.is_set() and time.monotonic() > deadline:
            job.status = ScanStatus.COMPLETED
            job.errors = errors + [{"message": f"Scan stopped at the {MAX_SCAN_WALL_CLOCK_SECONDS}s wall-clock limit "
                                                f"before finishing all requested ports/hosts."}]
            job.error_count = len(job.errors)
        db.add(job)
        db.commit()

        write_audit_log(
            db, admin_id=job.requested_by, admin_username="(system:phase2)", action="phase2_scan_completed",
            target_type="scan_job", target_id=job.id,
            details={"target": job.target_input, "status": job.status.value, "ports_tested": job.ports_tested},
        )

    except Exception as e:  # noqa: BLE001 — a scan job must never crash silently with no status update
        logger.exception("Phase 2 scan job %s failed", job_id)
        try:
            job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
            if job:
                job.status = ScanStatus.FAILED
                job.completed_at = datetime.now(timezone.utc)
                job.errors = (job.errors or []) + [{"message": "Internal error during scan execution."}]
                job.error_count = len(job.errors)
                db.add(job)
                db.commit()
            write_security_event(
                db, event_type="phase2_scan_failed", severity=SeverityLevel.MEDIUM,
                description=f"Phase 2 scan job {job_id} failed with an internal error.",
            )
        except Exception:  # noqa: BLE001
            logger.exception("Also failed to record the failure for job %s", job_id)
    finally:
        if acquired_slot:
            _global_scan_slots.release()
        _clear_event(job_id)
        db.close()
