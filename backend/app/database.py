from __future__ import annotations

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings


class Base(DeclarativeBase):
    pass


engine: Engine
SessionLocal: sessionmaker


def configure_database(url: str | None = None) -> None:
    """(Re)bind the global engine. Tests call this with an in-memory URL."""
    global engine, SessionLocal
    url = url or get_settings().database_url
    kwargs: dict = {"future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url:
            kwargs["poolclass"] = StaticPool
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _fk(dbapi_conn, _):  # noqa: ANN001
            dbapi_conn.execute("PRAGMA foreign_keys=ON")
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


_ADDED_COLUMNS = {  # table -> [(column, DDL type)] added after the first release; applied to pre-existing SQLite files
    "investigations": [("requested_mode", "VARCHAR(20)"), ("fallback_reason", "VARCHAR(300)")],
    "agent_execution_traces": [("initiated_by", "VARCHAR(30) DEFAULT 'orchestrator'")],
}


def _migrate() -> None:
    """Minimal additive migration (create_all never alters existing tables)."""
    from sqlalchemy import inspect, text
    insp = inspect(engine)
    with engine.begin() as conn:
        for table, cols in _ADDED_COLUMNS.items():
            if not insp.has_table(table):
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols:
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def init_db() -> None:
    from app import models  # noqa: F401  (register tables)
    Base.metadata.create_all(engine)
    _migrate()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


configure_database()
