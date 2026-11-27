"""
Create the first Super Admin account. Run once after setting up the
database:

    python seed.py

Reads credentials from environment variables so nothing is hardcoded:
    SEED_ADMIN_USERNAME, SEED_ADMIN_EMAIL, SEED_ADMIN_PASSWORD

If SEED_ADMIN_PASSWORD is not set, a strong random password is generated
and printed ONCE — store it immediately, it is not recoverable afterward.
"""
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(__file__))

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.models import AdminRole, AdminUser  # noqa: E402
from app.security import hash_password, password_meets_policy  # noqa: E402


def generate_strong_password() -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%^&*"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(20))
        if password_meets_policy(pw):
            return pw


def main():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        username = os.getenv("SEED_ADMIN_USERNAME", "admin")
        email = os.getenv("SEED_ADMIN_EMAIL", "admin@example.com")
        password = os.getenv("SEED_ADMIN_PASSWORD")

        if db.query(AdminUser).filter(AdminUser.username == username).first():
            print(f"Admin '{username}' already exists — skipping.")
            return

        generated = False
        if not password:
            password = generate_strong_password()
            generated = True
        elif not password_meets_policy(password):
            print("SEED_ADMIN_PASSWORD does not meet policy (12+ chars, upper/lower/digit/symbol). Aborting.")
            sys.exit(1)

        admin = AdminUser(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role=AdminRole.SUPER_ADMIN,
        )
        db.add(admin)
        db.commit()

        print(f"Created Super Admin '{username}' ({email}).")
        if generated:
            print(f"Generated password (shown once, store it now): {password}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
