from pathlib import Path
from sqlalchemy import (
    MetaData,
    Table,
    Column as C,
    Integer as I,
    String as S,
    create_engine,
    event,
)
import os

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = Path(os.getenv("KEM_RUNTIME", ROOT / ".runtime"))
RUNTIME.mkdir(exist_ok=True, parents=True)
EDGE = RUNTIME / "edge"
EDGE.mkdir(exist_ok=True)
engine = create_engine(os.getenv("DATABASE_URL", f"sqlite:///{RUNTIME}/kem.db"))
if engine.dialect.name == "sqlite":

    @event.listens_for(engine, "connect")
    def sqlite(conn, _):
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")


meta = MetaData()
events = Table(
    "events",
    meta,
    C("id", I, primary_key=True),
    C("ts", I, index=True),
    C("ip", S, index=True),
    C("country", S),
    C("source", S),
    C("site", S),
    C("method", S),
    C("path", S),
    C("user", S),
    C("status", I),
    C("action", S),
    C("risk", I),
    C("ml", I),
    C("reason", S),
)
rules = Table(
    "policies",
    meta,
    C("id", I, primary_key=True),
    C("mode", S),
    C("kind", S),
    C("target", S),
    C("reason", S),
    C("created", I),
    C("until", I),
    C("actor", S),
)
audit = Table(
    "audit",
    meta,
    C("id", I, primary_key=True),
    C("mode", S),
    C("ts", I),
    C("actor", S),
    C("detail", S),
)
settings = Table("settings", meta, C("key", S, primary_key=True), C("value", S))
