from pathlib import Path
from sqlalchemy import (
    MetaData,
    Table,
    Column as C,
    Integer as I,
    Boolean as B,
    String as S,
    create_engine,
    event,
    inspect,
    text,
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
    C("ip", S),
    C("country", S),
    C("source", S),
    C("site", S),
    C("method", S),
    C("path", S),
    C("user", S),
    C("status", I),
    C("action", S),
    C("signal", S, server_default=""),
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

# One row per account and address that has signed in successfully.
familiar = Table(
    "familiar",
    meta,
    C("user", S, primary_key=True),
    C("ip", S, primary_key=True),
    C("first", I),
    C("last", I),
    C("count", I),
    C("country", S),
)

sites = Table(
    "sites",
    meta,
    C("name", S, primary_key=True),
    C("scheme", S),
    C("backend", S),
    C("protect", B),
    C("challenge", B),
    C("flood", B, server_default=text("TRUE")),
    C("created", I),
)
# Operator rules, evaluated by the gateway in this order.
filters = Table(
    "filters",
    meta,
    C("id", I, primary_key=True),
    C("position", I),
    C("name", S),
    C("site", S),
    C("action", S),
    C("when", S),
    C("enabled", B),
    C("created", I),
)


def prepare():
    """Create missing tables and add columns introduced after an earlier install."""
    meta.create_all(engine)
    if "signal" not in {c["name"] for c in inspect(engine).get_columns("events")}:
        with engine.begin() as c:
            c.execute(text("ALTER TABLE events ADD COLUMN signal VARCHAR DEFAULT ''"))
    if "flood" not in {c["name"] for c in inspect(engine).get_columns("sites")}:
        with engine.begin() as c:
            c.execute(text("ALTER TABLE sites ADD COLUMN flood BOOLEAN DEFAULT TRUE"))
