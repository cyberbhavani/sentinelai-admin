import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

_tmp_db_fd, _tmp_db_path = tempfile.mkstemp(suffix=".db")
os.close(_tmp_db_fd)

os.environ["ENV"] = "development"
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db_path}"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AdminRole, AdminUser  # noqa: E402
from app.security import hash_password  # noqa: E402

Base.metadata.create_all(bind=engine)


@pytest.fixture(autouse=True)
def reset_rate_limiters():
    """The in-memory rate limiters are module-level singletons so they persist across
    requests in production (by design) — but that means test runs must reset them
    between tests, since every test shares the same 'testclient' source IP."""
    from app.rate_limit import login_limiter, proxy_limiter
    login_limiter._hits.clear()
    proxy_limiter._hits.clear()
    yield


@pytest.fixture(autouse=True)
def clean_db():
    """Truncate every table after each test so tests are isolated without rebuilding the
    engine (the engine is shared with the logging middleware, which imports SessionLocal
    directly at module scope)."""
    yield
    db = SessionLocal()
    try:
        for table in reversed(Base.metadata.sorted_tables):
            db.execute(table.delete())
        db.commit()
    finally:
        db.close()


@pytest.fixture()
def db_session():
    session = SessionLocal()
    yield session
    session.close()


@pytest.fixture()
def client():
    return TestClient(app)


@pytest.fixture()
def super_admin(db_session):
    admin = AdminUser(
        username="root", email="root@example.com",
        password_hash=hash_password("SuperSecret!2345"), role=AdminRole.SUPER_ADMIN,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


@pytest.fixture()
def auditor(db_session):
    admin = AdminUser(
        username="audit_only", email="audit@example.com",
        password_hash=hash_password("AuditorPass!2345"), role=AdminRole.AUDITOR,
    )
    db_session.add(admin)
    db_session.commit()
    db_session.refresh(admin)
    return admin


def login(client: TestClient, username: str, password: str):
    resp = client.post("/api/admin/auth/login", json={"username": username, "password": password})
    csrf = client.cookies.get("sentinel_admin_csrf")
    return resp, ({"X-CSRF-Token": csrf} if csrf else {})


# Re-exported so pytest discovers them (pytest only auto-collects fixtures from files
# actually named conftest.py, not arbitrarily-named fixture modules).
from .phase2_conftest import live_listener, closed_port  # noqa: E402,F401
