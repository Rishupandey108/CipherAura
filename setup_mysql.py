"""One-time interactive configuration for MySQL 8 and Flask. Never overwrites .env."""
import getpass
import secrets
from pathlib import Path
import pymysql
from dotenv import set_key
from security import b64
from password_reset import valid_email

ROOT = Path(__file__).resolve().parent
env = ROOT / ".env"

def main():
    if env.exists():
        raise SystemExit(".env already exists. Edit it manually; do not replace the existing master key.")
    host = input("MySQL host [127.0.0.1]: ").strip() or "127.0.0.1"
    port = int(input("MySQL port [3306]: ").strip() or "3306")
    root = input("MySQL administrator username [root]: ").strip() or "root"
    root_pw = getpass.getpass("MySQL administrator password: ")
    db_pw = getpass.getpass("Choose a password for the securevault MySQL account: ")
    admin_pw = getpass.getpass("Choose web admin password (at least 12 characters): ")
    if len(db_pw) < 12 or len(admin_pw) < 12:
        raise SystemExit("Database and web administrator passwords must be at least 12 characters.")
    admin_email = input("Administrator recovery email (optional; blank keeps local placeholder): ").strip().lower()
    if admin_email and not valid_email(admin_email):
        raise SystemExit("Enter a valid administrator recovery email.")
    conn = pymysql.connect(host=host, port=port, user=root, password=root_pw, charset="utf8mb4", autocommit=True)
    try:
        with conn.cursor() as cur:
            cur.execute("CREATE DATABASE IF NOT EXISTS securevault CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
            cur.execute("CREATE USER IF NOT EXISTS 'securevault'@'localhost' IDENTIFIED BY %s", (db_pw,))
            cur.execute("GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES ON securevault.* TO 'securevault'@'localhost'")
    finally:
        conn.close()
    try:
        probe=pymysql.connect(host=host,port=port,user="securevault",password=db_pw,database="securevault",charset="utf8mb4")
        probe.close()
    except Exception:
        raise SystemExit("The DB account exists with another password or host permissions. Configure it in MySQL and retry. No .env was written.")
    demo=input("Enable test device mode for classroom demo (not biometric)? [y/N]: ").strip().lower()=="y"
    local_reset = demo and input("Enable private local password-reset outbox for the demo? [y/N]: ").strip().lower() == "y"
    values={"DB_ENGINE":"mysql","DB_HOST":host,"DB_PORT":str(port),"DB_USER":"securevault","DB_PASSWORD":db_pw,
            "DB_NAME":"securevault","ADMIN_PASSWORD":admin_pw,"ADMIN_EMAIL":admin_email,"RESET_DELIVERY":"local" if local_reset else "disabled","MASTER_KEY":b64(secrets.token_bytes(32)),
            "STORAGE_MODE":"local","DEMO_AUTH":"true" if demo else "false","APP_ORIGIN":"http://localhost:5000",
            "APP_RP_ID":"localhost","BIND_ADDRESS":"127.0.0.1","PORT":"5000","COOKIE_SECURE":"false"}
    env.touch(exist_ok=False, mode=0o600)
    for k,v in values.items():
        set_key(str(env),k,v)
    print("MySQL database and .env configured. Run python app.py. Back up .env securely; losing MASTER_KEY can make files unrecoverable.")

if __name__=="__main__":
    main()
