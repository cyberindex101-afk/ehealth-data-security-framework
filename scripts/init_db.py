"""
Database initialization script.

Purpose:
- Ensure all tables exist.
- Create default admin account for initial access if missing.

Usage:
    set -a; . /home/ubuntu/.config/ehealth.env; set +a
    source /home/ubuntu/ehealth/venv/bin/activate
    python /home/ubuntu/ehealth/scripts/init_db.py
"""

import os
import secrets
import sys

MIN_ADMIN_PASSWORD_LENGTH = 12

# Ensure the project root is on sys.path so this script works when called directly
# from any working directory.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app.database import Base, engine, SessionLocal
from app.migrations import run_startup_migrations
from app.models import User
from app.security import hash_password, generate_otp_secret


def resolve_admin_password() -> tuple[str, bool]:
    supplied = os.getenv("EHEALTH_ADMIN_PASSWORD")
    if supplied:
        if len(supplied) < MIN_ADMIN_PASSWORD_LENGTH:
            sys.exit(
                f"EHEALTH_ADMIN_PASSWORD must be at least {MIN_ADMIN_PASSWORD_LENGTH} characters."
            )
        return supplied, False
    return secrets.token_urlsafe(18), True


def main() -> None:
    """Create schema and seed default admin user if absent."""
    # For a brand-new database, create_all() builds every table INCLUDING the patients.full_name
    # column, because it is defined on the Patient model. No extra step is needed in that case.
    Base.metadata.create_all(bind=engine)

    # For an EXISTING database that predates these columns, apply the same idempotent migrations the
    # app runs at startup, so a manual `python scripts/init_db.py` also brings the schema up to date.
    run_startup_migrations(engine)

    db = SessionLocal()
    try:
        admin = db.query(User).filter(User.username == "admin").first()
        if not admin:
            password, generated = resolve_admin_password()
            admin = User(
                username="admin",
                full_name="Default Administrator",
                role="admin",
                password_hash=hash_password(password),
                otp_secret=generate_otp_secret(),
                is_active=True,
            )
            db.add(admin)
            db.commit()
            db.refresh(admin)
            print("Created admin user:")
            print("  username: admin")
            if generated:
                print("  password (generated, shown ONCE - save it now):", password)
            else:
                print("  password: taken from EHEALTH_ADMIN_PASSWORD (not printed)")
            print("  OTP secret (load into authenticator):", admin.otp_secret)
        else:
            print("Admin user already exists; no changes made.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
