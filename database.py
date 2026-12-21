"""SQLAlchemy engine, session factory and lightweight startup migrations."""
import os
import warnings

from dotenv import load_dotenv
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import SAWarning
from sqlalchemy.orm import DeclarativeBase, sessionmaker

load_dotenv()

# [1] DATABASE LOCATION: Local SQLite file (aura_fragrance.db) ba .env theke online DB link ney
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./aura_fragrance.db")

engine_kwargs: dict = {"pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}

# [2] DB ENGINE: Code ar Database er majhe main connection bridge banay
engine = create_engine(DATABASE_URL, **engine_kwargs)

if engine.dialect.name == "sqlite":

    # [3] SECURITY LOCK: SQLite e Foreign Key on kore jate bhul ID diye data na dhuke
    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
        """Enforce foreign-key rules on SQLite (off by default)."""
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


# SQLite stores NUMERIC as floating point; SQLAlchemy must convert back to
# Decimal on load and warns about it. Rounding behaviour is acceptable here.
warnings.filterwarnings(
    "ignore",
    message=r"Dialect sqlite\+pysqlite does not support Decimal objects natively",
    category=SAWarning,
)

# [4] USER SESSION: Prottek user er kaj er jonno alada temporary session banay
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


# [5] DB DOORKEEPER: Kaj shuru hole DB khole ar kaj sesh hole bondho kore (db.close)
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# [6] AUTO MIGRATION: Purono DB te coupon_code ba discount_amount na thakle nije theke jog kore
def ensure_order_columns() -> None:
    """Attach columns added after the first release (lightweight migration).

    ``create_all()`` never alters existing tables, so new columns must be
    added manually on startup. Safe to run repeatedly.
    """
    inspector = inspect(engine)
    if "orders" not in inspector.get_table_names():
        return
    existing = {column["name"] for column in inspector.get_columns("orders")}
    with engine.begin() as conn:
        if "coupon_code" not in existing:
            conn.execute(text("ALTER TABLE orders ADD COLUMN coupon_code VARCHAR(20)"))
        if "discount_amount" not in existing:
            conn.execute(
                text(
                    "ALTER TABLE orders ADD COLUMN discount_amount "
                    "NUMERIC(10, 2) DEFAULT 0"
                )
            )
