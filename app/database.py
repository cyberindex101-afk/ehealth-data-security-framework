"""
Database initialization and session lifecycle management.

This module is the persistence backbone of the framework.
It maps directly to the "Cloud Storage Layer" in the 7-layer architecture.
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from app.config import settings


# SQLAlchemy engine represents the connection factory to PostgreSQL.
# `pool_pre_ping=True` allows stale connection detection, important for long-running services.
engine = create_engine(settings.database_url, pool_pre_ping=True)

# SessionLocal is used as a per-request unit-of-work in FastAPI dependencies.
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base class for all ORM models.
Base = declarative_base()


def get_db():
    """
    FastAPI dependency that yields one database session per request.

    Why yield/try/finally:
    - Ensures each request gets a clean session.
    - Ensures session is always closed, preventing connection leaks.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
