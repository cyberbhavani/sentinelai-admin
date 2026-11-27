"""
Shared fixtures for Phase 2 tests. Uses a REAL local listening socket —
per the brief's explicit instruction, scan correctness is proven against
real TCP behavior, not mocks. Mocks are reserved for things that would be
unsafe/slow/non-deterministic to do for real in CI (NVD CVE lookups).
"""
import socket
import threading
import time

import pytest


@pytest.fixture()
def live_listener():
    """
    A real TCP server bound to 127.0.0.1 on an OS-assigned free port,
    accepting connections and sending a fixed banner. Yields (host, port).
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(20)
    srv.settimeout(0.5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            try:
                conn.sendall(b"LIVE-TEST-BANNER/1.2.3\r\n")
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    time.sleep(0.05)
    try:
        yield "127.0.0.1", port
    finally:
        stop.set()
        t.join(timeout=2)
        srv.close()


@pytest.fixture()
def closed_port() -> int:
    """A port that's almost certainly not listening on 127.0.0.1, for a real 'closed' result."""
    # Bind to 0 to get a free port, then immediately close it — nothing listens there a moment later.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
