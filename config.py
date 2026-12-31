import os
from pathlib import Path
from dotenv import load_dotenv
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

def flag(name, default=False):
    return os.getenv(name, str(default)).lower() in ("1", "true", "yes")

def settings():
    engine = os.getenv("DB_ENGINE", "mysql").lower()
    if engine not in {"mysql", "sqlite"}:
        raise ValueError("DB_ENGINE must be mysql or sqlite")
    return {
        "DB_ENGINE": engine,
        "DB_HOST": os.getenv("DB_HOST", "127.0.0.1"),
        "DB_PORT": int(os.getenv("DB_PORT", "3306")),
        "DB_USER": os.getenv("DB_USER", "securevault"),
        "DB_PASSWORD": os.getenv("DB_PASSWORD", ""),
        "DB_NAME": os.getenv("DB_NAME", "securevault"),
        "SQLITE_PATH": os.getenv("SQLITE_PATH", str(BASE_DIR / "data" / "securevault.db")),
        "STORAGE_MODE": os.getenv("STORAGE_MODE", "local"),
        "STORAGE_PATH": os.getenv("STORAGE_PATH", str(BASE_DIR / "data" / "objects")),
        "MINIO_ENDPOINT": os.getenv("MINIO_ENDPOINT", "localhost:9000"),
        "MINIO_USER": os.getenv("MINIO_USER", ""),
        "MINIO_PASSWORD": os.getenv("MINIO_PASSWORD", ""),
        "MINIO_BUCKET": os.getenv("MINIO_BUCKET", "securevault"),
        "MINIO_SECURE": flag("MINIO_SECURE"),
        "MASTER_KEY": os.getenv("MASTER_KEY", ""),
        "MASTER_PATH": os.getenv("MASTER_PATH", str(BASE_DIR / "data" / "master.key")),
        "ADMIN_PASSWORD": os.getenv("ADMIN_PASSWORD", "Admin@12345!" if engine == "sqlite" else ""),
        "ADMIN_EMAIL": os.getenv("ADMIN_EMAIL", "").strip().lower(),
        "RESET_DELIVERY": os.getenv("RESET_DELIVERY", "local" if engine == "sqlite" else "disabled").lower(),
        "RESET_OUTBOX_PATH": os.getenv("RESET_OUTBOX_PATH", str(BASE_DIR / "data" / "reset_outbox")),
        "SMTP_HOST": os.getenv("SMTP_HOST", ""),
        "SMTP_PORT": int(os.getenv("SMTP_PORT", "587")),
        "SMTP_USERNAME": os.getenv("SMTP_USERNAME", ""),
        "SMTP_PASSWORD": os.getenv("SMTP_PASSWORD", ""),
        "SMTP_FROM": os.getenv("SMTP_FROM", ""),
        "SMTP_SECURITY": os.getenv("SMTP_SECURITY", "starttls").lower(),
        "DEMO_AUTH": flag("DEMO_AUTH", engine == "sqlite"),
        "APP_ORIGIN": os.getenv("APP_ORIGIN", "http://localhost:5000"),
        "APP_RP_ID": os.getenv("APP_RP_ID", "localhost"),
        "COOKIE_SECURE": flag("COOKIE_SECURE"),
        "SESSION_SECONDS": 1800,
        "MAX_CONTENT_LENGTH": 12 * 1024 * 1024,
        "MAX_FILE_SIZE": 10 * 1024 * 1024,
        "BIND_ADDRESS": os.getenv("BIND_ADDRESS", "127.0.0.1"),
        "PORT": int(os.getenv("PORT", "5000")),
        "JSON_SORT_KEYS": False,
    }
