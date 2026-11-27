"""
Scan profiles — port lists and server-enforced limits. These are the same
limits regardless of what a caller requests; a "Custom" profile is clamped
to them, never allowed to exceed them.
"""
from ..models_phase2 import ScanProfile

# Same common-ports list cli.py uses for its "Quick scan" preset, kept
# identical so a port set someone is used to from the CLI behaves the same
# way here.
QUICK_PORTS = [21, 22, 23, 25, 53, 80, 111, 139, 443, 445, 512, 513, 514,
               1099, 1524, 2049, 2121, 3306, 3389, 5432, 5900, 6000, 6667, 8009, 8080, 8180]

STANDARD_PORTS = list(range(1, 1025))

# "Extended" sits between Standard (1-1024) and Full (1-65535): the reserved range plus the
# common high range where web apps, dev servers, and proxies tend to listen.
EXTENDED_PORTS = list(range(1, 8001))

FULL_PORTS = list(range(1, 65536))

# Server-enforced hard limits — a Custom scan is clamped to these, never allowed past them.
# MAX_PORTS_PER_SCAN is the true max (65535) because Full Scan is an explicit required
# profile — the real protection against an abusive scan isn't a low port-count cap, it's
# MAX_CONCURRENCY + MAX_SCAN_WALL_CLOCK_SECONDS below plus the per-admin/global scan-slot
# limits in scan_service.py: a scan that would run too long gets cut off regardless of how
# many ports were requested.
MAX_PORTS_PER_SCAN = 65535
MAX_CONCURRENCY = 200
MIN_CONCURRENCY = 1
MAX_TIMEOUT_SECONDS = 10.0
MIN_TIMEOUT_SECONDS = 0.1
MAX_CONCURRENT_SCANS_PER_ADMIN = 2
MAX_SCAN_WALL_CLOCK_SECONDS = 900  # hard stop safety net, independent of cancellation; raised
                                   # from 600s to give a Full Scan at default timeout room to
                                   # finish — see IMPLEMENTATION_NOTES.md for the worst-case math

DEFAULT_TIMEOUT = 1.0
DEFAULT_CONCURRENCY = 50


def profile_descriptor() -> list[dict]:
    """What GET /api/v2/phase2/profiles returns — lets the UI show exactly what each profile does."""
    return [
        {
            "profile": ScanProfile.QUICK.value,
            "label": "Quick scan — common ports",
            "ports_count": len(QUICK_PORTS),
            "default_timeout": DEFAULT_TIMEOUT,
            "default_concurrency": min(DEFAULT_CONCURRENCY, len(QUICK_PORTS)),
            "configurable": False,
        },
        {
            "profile": ScanProfile.STANDARD.value,
            "label": "Standard scan — reserved ports 1-1024",
            "ports_count": len(STANDARD_PORTS),
            "default_timeout": DEFAULT_TIMEOUT,
            "default_concurrency": DEFAULT_CONCURRENCY,
            "configurable": False,
        },
        {
            "profile": ScanProfile.EXTENDED.value,
            "label": "Extended scan — ports 1-8000",
            "ports_count": len(EXTENDED_PORTS),
            "default_timeout": DEFAULT_TIMEOUT,
            "default_concurrency": DEFAULT_CONCURRENCY,
            "configurable": False,
        },
        {
            "profile": ScanProfile.FULL.value,
            "label": "Full TCP port scan — all 65,535 ports (slow)",
            "ports_count": len(FULL_PORTS),
            "default_timeout": DEFAULT_TIMEOUT,
            "default_concurrency": MAX_CONCURRENCY,
            "configurable": False,
            "warning": f"Can take several minutes. Hard-capped at {MAX_SCAN_WALL_CLOCK_SECONDS}s "
                       f"wall-clock regardless of progress.",
        },
        {
            "profile": ScanProfile.CUSTOM.value,
            "label": "Custom — choose ports, timeout, concurrency",
            "ports_count": None,
            "default_timeout": DEFAULT_TIMEOUT,
            "default_concurrency": DEFAULT_CONCURRENCY,
            "configurable": True,
            "limits": {
                "max_ports_per_scan": MAX_PORTS_PER_SCAN,
                "max_concurrency": MAX_CONCURRENCY,
                "max_timeout_seconds": MAX_TIMEOUT_SECONDS,
                "min_timeout_seconds": MIN_TIMEOUT_SECONDS,
            },
        },
    ]


def parse_port_spec(spec: str) -> list[int]:
    """'22,80,443' / '1-1024' / '22,80-85' -> sorted deduped list[int]. Mirrors main.py's parse_ports()."""
    ports: list[int] = []
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_str, end_str = part.split("-", 1)
            start, end = int(start_str), int(end_str)
            if start > end:
                start, end = end, start
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    for p in ports:
        if not 1 <= p <= 65535:
            raise ValueError(f"Invalid port: {p} (must be 1-65535)")
    if not ports:
        raise ValueError("No valid port found in the specification.")
    return sorted(set(ports))


def resolve_profile_config(profile: ScanProfile, custom_ports: str | None, custom_timeout: float | None,
                            custom_concurrency: int | None) -> tuple[list[int], float, int]:
    """Returns (ports, timeout, concurrency), clamped to server limits regardless of profile."""
    if profile == ScanProfile.QUICK:
        ports = list(QUICK_PORTS)
        timeout = DEFAULT_TIMEOUT
        concurrency = min(DEFAULT_CONCURRENCY, len(ports))
    elif profile == ScanProfile.STANDARD:
        ports = list(STANDARD_PORTS)
        timeout = DEFAULT_TIMEOUT
        concurrency = DEFAULT_CONCURRENCY
    elif profile == ScanProfile.EXTENDED:
        ports = list(EXTENDED_PORTS)
        timeout = DEFAULT_TIMEOUT
        concurrency = DEFAULT_CONCURRENCY
    elif profile == ScanProfile.FULL:
        ports = list(FULL_PORTS)
        timeout = DEFAULT_TIMEOUT
        concurrency = MAX_CONCURRENCY
    else:  # CUSTOM
        if not custom_ports:
            raise ValueError("Custom profile requires 'ports'.")
        ports = parse_port_spec(custom_ports)
        timeout = custom_timeout if custom_timeout is not None else DEFAULT_TIMEOUT
        concurrency = custom_concurrency if custom_concurrency is not None else DEFAULT_CONCURRENCY

    if len(ports) > MAX_PORTS_PER_SCAN:
        raise ValueError(f"Too many ports requested ({len(ports)}) — max {MAX_PORTS_PER_SCAN} per scan.")
    timeout = max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, timeout))
    concurrency = max(MIN_CONCURRENCY, min(MAX_CONCURRENCY, concurrency))
    return ports, timeout, concurrency
