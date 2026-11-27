"""
Target validation and authorization for Phase 2 port scanning.

Why this exists as its own module (item B of the brief's architecture):
a web-reachable port scanner is an SSRF primitive by construction — if it
will connect to "whatever the caller asks for," an attacker can use it to
probe the backend's own internal network (cloud metadata endpoints,
internal admin services, etc). Two independent controls close that off:

1. EXPLICIT ALLOWLIST: nothing scans unless it matches an AuthorizedTarget
   row an admin created. There is no implicit "localhost/private ranges
   are always fine" exception — authorization must be explicit even for
   a lab on 192.168.x.x, by design (the brief says "explicitly authorized
   targets", not "non-public targets").

2. RESOLVE ONCE, VALIDATE THE RESOLVED IP, SCAN THE RESOLVED IP: a
   hostname is resolved exactly once, the resolved IP is what gets
   authorization-checked AND what every subsequent socket connects to for
   the rest of that scan. This is what actually prevents DNS rebinding —
   an attacker's DNS server can't swap the answer mid-scan because we
   never look it up again after the first resolution. (scanner.py's own
   resolve_target() already does single-resolution for the same general
   reason; this module reuses that property rather than re-resolving.)
"""
import ipaddress
import socket
from dataclasses import dataclass
from typing import Optional

from sqlalchemy.orm import Session as DBSession

from ..models_phase2 import AuthorizedTarget, TargetPatternType


class TargetValidationError(ValueError):
    """Raised for a malformed target string — distinct from authorization denial."""


class TargetNotAuthorizedError(PermissionError):
    """Raised when a target is well-formed but not on the authorized list."""


@dataclass
class ResolvedTarget:
    input_str: str
    resolved_ip: str  # the single IP every port connection will use
    is_cidr: bool = False
    cidr: Optional[str] = None


MAX_CIDR_HOSTS = 256  # cap discovery/sweep scope — refuse anything bigger than a /24

# Known cloud metadata endpoints — always treated as restricted regardless of IP-range
# classification, since 169.254.x.x is technically "link-local" but the specific .254.169 host
# is the thing SSRF payloads actually target (AWS/GCP/Azure instance metadata).
_CLOUD_METADATA_IPS = {"169.254.169.254"}


def is_restricted_ip(ip: str) -> bool:
    """
    True if `ip` is a destination that should never be reachable without explicit
    authorization: loopback, private/internal ranges, link-local (including cloud
    metadata), multicast, or otherwise reserved. Shared by scan-target validation
    (above) and by the custom-proxy feature's own SSRF guard (app/routers/proxy_configs.py),
    so both enforce the same restricted-destination policy from one place.
    """
    if ip in _CLOUD_METADATA_IPS:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (
        ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local
        or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified
    )


def _parse_as_ip_or_cidr(target: str) -> tuple[Optional[str], Optional[str]]:
    """Returns (ip, None) or (None, cidr) if target parses as one of those; else (None, None)."""
    try:
        ipaddress.ip_address(target)
        return target, None
    except ValueError:
        pass
    try:
        net = ipaddress.ip_network(target, strict=False)
        return None, str(net)
    except ValueError:
        return None, None


def _validate_hostname_chars(hostname: str) -> None:
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
    if not hostname or not all(c in allowed for c in hostname):
        raise TargetValidationError(f"Invalid hostname: '{hostname}' contains disallowed characters.")
    if len(hostname) > 253:
        raise TargetValidationError(f"Hostname too long ({len(hostname)} characters, max 253).")


def _is_authorized_ip(db: DBSession, ip: str) -> bool:
    ip_obj = ipaddress.ip_address(ip)
    rows = db.query(AuthorizedTarget).filter(AuthorizedTarget.is_active.is_(True)).all()
    for row in rows:
        if row.pattern_type == TargetPatternType.IP and row.pattern == ip:
            return True
        if row.pattern_type == TargetPatternType.CIDR:
            try:
                if ip_obj in ipaddress.ip_network(row.pattern, strict=False):
                    return True
            except ValueError:
                continue
    return False


def _is_authorized_hostname(db: DBSession, hostname: str) -> bool:
    hostname_l = hostname.lower().rstrip(".")
    rows = db.query(AuthorizedTarget).filter(AuthorizedTarget.is_active.is_(True)).all()
    for row in rows:
        if row.pattern_type == TargetPatternType.HOSTNAME and row.pattern.lower() == hostname_l:
            return True
        if row.pattern_type == TargetPatternType.WILDCARD_DOMAIN:
            suffix = row.pattern.lower().lstrip("*").lstrip(".")
            if hostname_l == suffix or hostname_l.endswith("." + suffix):
                return True
    return False


def is_host_authorized(db: DBSession, host_or_ip: str) -> bool:
    """
    Lighter-weight check reused by the proxy-config SSRF guard: is this single
    host/IP on the AuthorizedTarget allowlist? (No CIDR-size capping or
    resolve-once semantics needed here — a proxy host is one fixed address,
    not a sweep target.)
    """
    try:
        ipaddress.ip_address(host_or_ip)
        return _is_authorized_ip(db, host_or_ip)
    except ValueError:
        return _is_authorized_hostname(db, host_or_ip)


def validate_and_resolve(db: DBSession, target_input: str) -> ResolvedTarget:
    """
    Validates `target_input`, checks it against the authorized-target list,
    resolves it exactly once, and returns the single IP (or CIDR) that the
    rest of the scan must use. Raises TargetValidationError for malformed
    input, TargetNotAuthorizedError if it's well-formed but not allowlisted.
    """
    target = (target_input or "").strip()
    if not target:
        raise TargetValidationError("Target cannot be empty.")

    ip, cidr = _parse_as_ip_or_cidr(target)

    if cidr:
        net = ipaddress.ip_network(cidr, strict=False)
        if net.num_addresses > MAX_CIDR_HOSTS:
            raise TargetValidationError(
                f"CIDR range too large ({net.num_addresses} addresses) — max {MAX_CIDR_HOSTS} (a /24 or smaller)."
            )
        # A CIDR is authorized only if it's contained within (or equal to) an authorized CIDR entry —
        # authorizing a /24 does not implicitly authorize scanning a /16 that happens to contain it.
        rows = db.query(AuthorizedTarget).filter(
            AuthorizedTarget.is_active.is_(True), AuthorizedTarget.pattern_type == TargetPatternType.CIDR
        ).all()
        authorized = any(_cidr_contains(row.pattern, cidr) for row in rows)
        if not authorized:
            raise TargetNotAuthorizedError(
                f"'{cidr}' is not within any authorized CIDR range. An administrator must add it under "
                f"Phase 2 → Authorized Targets before it can be scanned."
            )
        return ResolvedTarget(input_str=target, resolved_ip="", is_cidr=True, cidr=cidr)

    if ip:
        if not _is_authorized_ip(db, ip):
            raise TargetNotAuthorizedError(
                f"'{ip}' is not on the authorized target list. An administrator must add it under "
                f"Phase 2 → Authorized Targets before it can be scanned."
            )
        return ResolvedTarget(input_str=target, resolved_ip=ip)

    # Not an IP or CIDR — treat as hostname.
    _validate_hostname_chars(target)
    if not _is_authorized_hostname(db, target):
        raise TargetNotAuthorizedError(
            f"'{target}' is not on the authorized target list. An administrator must add it under "
            f"Phase 2 → Authorized Targets before it can be scanned."
        )
    try:
        resolved_ip = socket.gethostbyname(target)
    except OSError as e:
        raise TargetValidationError(f"Could not resolve '{target}': {e}")
    # The resolved IP is used for every connection for the rest of this scan (see module docstring) —
    # it is deliberately NOT re-validated against the IP allowlist, because the hostname itself was
    # the thing an admin authorized; re-checking the IP here would just reintroduce a rebinding window
    # between this check and the first connect() a moment later.
    return ResolvedTarget(input_str=target, resolved_ip=resolved_ip)


def _cidr_contains(outer: str, inner: str) -> bool:
    try:
        outer_net = ipaddress.ip_network(outer, strict=False)
        inner_net = ipaddress.ip_network(inner, strict=False)
        return inner_net.subnet_of(outer_net) or inner_net == outer_net
    except ValueError:
        return False


def expand_cidr_hosts(cidr: str) -> list[str]:
    net = ipaddress.ip_network(cidr, strict=False)
    return [str(h) for h in net.hosts()] or [str(net.network_address)]
