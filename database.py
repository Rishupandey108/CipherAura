"""PyMySQL is the only MySQL connector. SQLite is an explicit offline test mode."""
import sqlite3
from pathlib import Path
import pymysql
from flask import current_app, g
from config import BASE_DIR

def connect(config):
    if config["DB_ENGINE"] == "sqlite":
        path = Path(config["SQLITE_PATH"])
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn
    if not config["DB_PASSWORD"]:
        raise RuntimeError("Set DB_PASSWORD in .env before starting MySQL mode.")
    return pymysql.connect(
        host=config["DB_HOST"], port=config["DB_PORT"],
        user=config["DB_USER"], password=config["DB_PASSWORD"],
        database=config["DB_NAME"], charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor, autocommit=False, connect_timeout=10,
    )

def get_db():
    if "db" not in g:
        g.db = connect(current_app.config)
        if current_app.config["DB_ENGINE"] == "sqlite":
            g.db.execute("BEGIN IMMEDIATE")
        else:
            g.db.begin()
    return g.db

def sql(query):
    return query.replace(" FOR UPDATE", "") if current_app.config["DB_ENGINE"] == "sqlite" else query.replace("?", "%s")

def execute(query, params=()):
    with_cursor = get_db().cursor()
    try:
        with_cursor.execute(sql(query), params)
        return with_cursor.rowcount
    finally:
        with_cursor.close()

def rows(query, params=()):
    cur = get_db().cursor()
    try:
        cur.execute(sql(query), params)
        return [dict(row) for row in cur.fetchall()]
    finally:
        cur.close()

def one(query, params=()):
    rs = rows(query, params)
    return rs[0] if rs else None

def scalar(query, params=()):
    row = one(query, params)
    return next(iter(row.values())) if row else None

def initialize(app):
    conn = connect(app.config)
    try:
        with_conn = conn.cursor()
        try:
            for statement in (BASE_DIR / "database" / "schema.sql").read_text(encoding="utf-8").split(";"):
                if statement.strip():
                    with_conn.execute(statement)
            conn.commit()
        finally:
            with_conn.close()
    finally:
        conn.close()
