import sqlite3
from pathlib import Path
from typing import Optional

from app.paths import database_path

DB_PATH = database_path()

def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(str(DB_PATH))

def init_db():
    schema_path = Path(__file__).resolve().parent / "schema.sql"
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    cursor = conn.cursor()
    with open(schema_path, "r") as f:
        cursor.executescript(f.read())
    conn.commit()
    conn.close()
