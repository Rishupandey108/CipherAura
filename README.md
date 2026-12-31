# CipherAura — Secure File Sharing Using Advanced Encryption Techniques
**Complete academic project · Python Flask + MySQL 8 · Batch 4**

This implementation follows the supplied seven-module, four-additional-feature project requirements, using the requested Python and Flask backend instead of Java/Spring Boot. React + HTML5/CSS/JavaScript forms the responsive frontend (prebuilt into static/). PyMySQL is the only MySQL connector. A locally stored original cybersecurity image is used on the sign-in page and dashboard.

## Updates in CipherAura
- New project name throughout the login page, user/admin dashboard, page title, footer and WebAuthn display name.
- Forgot Password link, registered-email request page and secure reset-password page.
- Eye controls to show/hide password text while typing on login, registration password and confirmation, reset password and confirmation, and all change-password fields. All password fields are masked by default.
- Reset token expiry, one-time use, hashed token storage, generic request responses, request throttling, audit events, session revocation and pending file challenge invalidation.
- Preserved original AES-256-GCM, RSA-OAEP, SHA-256, ECDSA/WebAuthn device verification, access permissions, key rotation, Flask, MySQL/PyMySQL, offline demo, and local/MinIO storage.

## 1. System requirements
- Windows 10/11; Python **3.10.11** recommended (source is Python 3.10-compatible).
- MySQL Server 8.0, Chrome or Microsoft Edge.
- 8 GB RAM and approximately 1 GB free disk space.
- Node.js 20/22 only if changing the React source. The compiled frontend is included; Node is not needed to start the application.
- Platform authenticator (Windows Hello, compatible fingerprint reader, face or PIN) for native WebAuthn verification. A labeled test workflow is available in classroom demo mode.

## 2. Recommended Windows installation (MySQL)
1. Extract the ZIP, then open the CipherAura_Flask directory.
2. Install Python and MySQL Server. Confirm in Command Prompt: `python --version` and `mysql --version`.
3. Start the MySQL service. Run **INSTALL_REQUIREMENTS.bat** to create a virtual environment and install Python dependencies.
4. Run **CONFIGURE_MYSQL.bat**. Enter your actual MySQL admin username/password, choose a strong dedicated database password and web admin password (12+ characters), and choose whether to enable the non-biometric test device mode. Optionally enter a real administrator recovery email; the local demo may enable the private recovery outbox.
5. The setup script creates database `securevault` and dedicated user `securevault`, generates a random master key and saves settings in .env. It refuses to overwrite an existing .env. Keep the master key safe.
6. Run **START_MYSQL.bat**. Application tables and the initial admin account are created automatically. Open **http://localhost:5000** in Chrome/Edge.
7. Sign in as admin with the password entered during setup, or register users.

The default MySQL mode uses local private encrypted-object storage, which avoids needing a second server. To use the PDF's MinIO storage, see Section 5. Both options keep ciphertext outside the publicly served static directory.

### Manual MySQL configuration
If you already created a database, execute database/create_database.sql as a MySQL administrator after choosing a non-placeholder password. Or create the database via MySQL Workbench and use your existing user credentials. Copy .env.example to .env and change DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME and ADMIN_PASSWORD. Generate a persistent 32-byte master key:
```bat
python scripts\generate_master_key.py
```
Paste output in MASTER_KEY. Never regenerate it for an existing installation. Then:
```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
The schema (database/schema.sql) is applied automatically, including the new password_resets table. Use http://localhost:5000 exactly, not 127.0.0.1, unless you configure the origin and RP ID to match. For PyMySQL MySQL 8 caching_sha2_password support, cryptography is included.

### Offline quick demonstration (without MySQL)
After installing dependencies, run START_DEMO.bat. This launches the same application with a separate SQLite database, local object storage and test device option. First-start demo admin: **admin / Admin@12345!**. This is a demonstration convenience; the actual configured project uses MySQL.
Linux/macOS: `DB_ENGINE=sqlite STORAGE_MODE=local DEMO_AUTH=true python app.py`.
The first-start demo admin recovery address is `admin@CipherAura.local` (an existing installation may still use its previous address). The demo launcher enables a private local recovery outbox. The data directory persists across restarts. Stop Flask with Ctrl+C. Do not delete the database, master key or browser site storage.

## 3. Registration and functional workflow
1. Register **recipient Bob** with full name, username, email, phone, organization, department, city, state, country, password and confirmation (11 form inputs).
2. Login as Bob. Select **Device security** → select WebAuthn platform authenticator and enroll. Use your OS biometric/face/PIN prompt. If unsupported, explicitly choose **Test device · ECDSA (not biometric)**, available only if DEMO_AUTH=true. The test option uses a local software key and does not claim a biometric result.
3. Logout. Register **sender Alice**, sign in and enroll her device as well.
4. Alice → Upload & encrypt → select an example file (up to 10 MB), select Bob, and Encrypt & share.
5. Open My files. Details shows file ID, version and SHA-256 hash. Manage permissions allows sharing with a new recipient, revocation or upload of a replacement version.
6. Bob logs in → Shared with me → download icon → select device → Verify & decrypt. A fresh one-time challenge binds the account, file, version, ciphertext hash, and device. The server releases only the matching key envelope after verification. Decryption happens in the original browser using the RSA private key.
7. Alice revokes Bob. New AES-256 data key and nonce are generated, the file is re-encrypted, a new version published, envelopes replaced, and pending challenges invalidated. Bob loses future access. Remaining recipients can download the rotated version.
8. Activity history captures uploads, challenges, authorization results, releases, sharing and revocation. Admin can review counts, users and audit logs but has no in-app file-download access.
9. Logout invalidates the server-side session. Login rotates the session ID. The session cookie is HTTP-only and SameSite Strict; mutating API calls require a CSRF token, and inactivity expires the session after 30 minutes.

Use two accounts in the same persistent browser profile by logging out between accounts, or separate permanent profiles. Do not use incognito; it can discard keys on close. Never clear IndexedDB/site data for this origin unless you accept the loss of decryption access.

## Account recovery: Forgot Password

### Test immediately without an external email service (local demo)
1. Run INSTALL_REQUIREMENTS.bat (if not installed), then START_DEMO.bat. Sign up a test user with a valid email address and remember that registered email. The default new demo admin email is admin@CipherAura.local, or ADMIN_EMAIL if explicitly configured.
2. On the login screen click **Forgot password?**. Enter the registered email and click **Send reset link**.
3. In the project directory open **data/reset_outbox/**. Open the newest private reset-*.eml file with a text editor. Copy the full http://localhost:5000/#reset=... link into the same browser. The file is a local-only demonstration of an email; no external email is sent.
4. Enter and confirm a new password of 12–128 characters; use the eye icons to reveal/hide each password while typing. Click **Reset password**. Sign in using your new password. The link expires after 15 minutes and is valid only once; a new successful request invalidates the previous link. A 60-second account cooldown applies, with at most 3 requests per 15 minutes; IP-based throttles also apply.
5. Original files and browser key references remain unchanged. Previous sign-in sessions and pending download challenges for the reset account are revoked. Resetting a password does not recover a lost non-exportable browser private key; use the original persistent browser profile for file decryption.

Local mode is enabled only when DEMO_AUTH=true and the app binds to loopback. You can also use it for a private **MySQL academic demo** by setting RESET_DELIVERY=local, DEMO_AUTH=true and BIND_ADDRESS=127.0.0.1 in .env (choose demo mode in setup_mysql.py). Do not publicly expose the local application or outbox. The operator has access to these reset messages, so local mode is not suitable for real user accounts. Expired EML files are opportunistically removed on the next request; delete test messages after use. Never move the outbox under static/ or share it with students/users.

### Send real email via SMTP (MySQL or SQLite, optional)
In .env, configure a mail provider that you are authorized to use. For example, use your provider's official SMTP settings and an app-specific password when required; do not hard-code account credentials. Example placeholders:

```ini
RESET_DELIVERY=smtp
SMTP_HOST=smtp.your-provider.example
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USERNAME=your-authorized-mailbox@example.com
SMTP_PASSWORD=your-provider-app-password
SMTP_FROM=your-authorized-mailbox@example.com
ADMIN_EMAIL=admin@example.com
```

For implicit TLS set SMTP_SECURITY=ssl and the provider's SSL port (often 465). The application validates TLS certificates and never shows a raw reset token in the API or logs. It builds links from the trusted APP_ORIGIN setting rather than the request Host header. Use HTTPS and secure cookies for non-local deployments, and ensure the origin matches the address users actually open. SMTP delivery is optional and must be configured; MySQL defaults to disabled recovery delivery until SMTP or explicit private demo mode is set. If disabled, the forgot-password screen shows the configuration warning. Docker Compose also accepts the named SMTP environment variables; use SMTP rather than local mode in Docker's non-loopback bind.

When ADMIN_EMAIL is set explicitly, the existing admin account's recovery email is updated on startup and any outstanding admin reset tokens are invalidated. Do not reuse another user's email. Existing user emails are not modified. The database stores only SHA-256 token hashes with expiry and used status. Successful resets use the original scrypt password hashing and revoke sessions. Request replies are generic (including nonexistent accounts) to avoid disclosing account existence in the response text. For production use an asynchronous email queue, verified registration emails, distributed rate limiting, HTTPS, monitoring and independent security review. SMTP provider calls here are synchronous for the local academic implementation. No live SMTP credentials were supplied or used in tests.

### Upgrading the existing SecureVault installation without losing files
- Stop the old application and back up your existing MySQL database (or SQLite file), .env, private data/objects, master key and browser profile. Extract the updated project separately. For an in-place upgrade, replace application source, static/ and database/schema.sql, add password_reset.py, and preserve your existing .env and data. Alternatively transfer your backed-up private configuration/storage to the new folder and maintain the same database/paths.
- Startup creates the password_resets table if absent. No existing table or file is dropped. Preserve the existing master key and **the same browser origin**. Keep your original IndexedDB keys. Do not reset or regenerate the encryption master key and do not clear browser site data.
- The internal MySQL database/user name securevault, MinIO bucket, SQLite filename, session cookie, browser IndexedDB name and encryption/challenge domain separators intentionally remain the original values for compatibility. The user-facing project name is CipherAura. Existing data is not renamed or re-encrypted just for branding.
- The attached original ZIP contained source and no actual private production database or user keys. This updated ZIP is a separate copy, not a destructive replacement of your original.

## 4. Source structure
```text
CipherAura_Flask/
├── app.py                     Flask REST API, session logic, seven project modules
├── config.py                  Environment configuration
├── database.py                PyMySQL + optional SQLite adapter
├── security.py                AES-GCM, RSA-OAEP, P-256, WebAuthn
├── password_reset.py          Secure reset email / local demo outbox
├── storage.py                 Local ciphertext/MinIO object store
├── setup_mysql.py             Interactive one-time MySQL configuration
├── requirements.txt           Python dependencies
├── database/
│   ├── create_database.sql    MySQL database creation
│   └── schema.sql             Tables including server-side sessions and password recovery
├── frontend/                  Editable React source and background image
├── static/                    Prebuilt UI and local background image
├── tests/                     Automated functional and crypto tests
├── docs/                      Requirements traceability and API/documentation
├── INSTALL_REQUIREMENTS.bat
├── CONFIGURE_MYSQL.bat
├── START_MYSQL.bat
├── START_DEMO.bat
├── RUN_TESTS.bat
└── docker-compose.yml         Optional MySQL + MinIO local deployment
```
For UI changes: install Node.js, `cd frontend`, `npm ci`, `npm run build`, then run Flask at the project root. Because the production UI and API are same-origin, WebAuthn and CSRF headers work directly. Use compiled Flask UI for verification (not the Vite dev server on a different origin).

## 5. Optional MinIO object storage (full document stack)
If MinIO is installed locally, start MinIO with a private data directory, then set these values in .env:
```text
STORAGE_MODE=minio
MINIO_ENDPOINT=localhost:9000
MINIO_USER=your_minio_access_key
MINIO_PASSWORD=your_minio_secret_key
MINIO_BUCKET=securevault
MINIO_SECURE=false
```
The app creates the bucket if needed and accesses it through MinIO's private API. Never make the bucket public. Use TLS and a restricted service account for any real deployment.

Or install Docker Desktop and copy .env.docker.example to a dedicated .env (do not overwrite your local .env/master key). Fill all placeholders, including MASTER_KEY generated with the script. Run `docker compose up --build -d`; open http://localhost:5000. MySQL and MinIO are persistent containers. MinIO console: localhost:9001. Stop with `docker compose down` (avoid -v unless intentionally deleting data). Docker deployment is bound to localhost, for a demonstration only.

## 6. Testing
```bat
python -m unittest discover -s tests -v
```
Tests create isolated temporary databases and object storage. They cover AES integrity and AAD, challenge binding, WebAuthn synthetic credential/proof verification, session rotation and logout, admin access, enrollment, multi-recipient upload, RSA isolation, download, expired/reused/bad signatures, revocation, version updates and audit events. See docs/TEST_RESULTS.md for the actual execution record.

## 7. Security limitations
This is a functional academic prototype, not independent security certification or a production-ready product. Do not use sensitive real files for classroom testing.
- WebAuthn verifies user presence, verification and signatures through the platform authenticator. The OS chooses whether fingerprint, face or PIN is used. The project does not obtain or store raw fingerprint images or biometric templates. The optional Siamese CNN is not included because the supplied PDF requires supported fingerprint data/acquisition and guide approval before implementing it. No invented biometric or model accuracy is presented.
- The server receives upload plaintext and holds a master wrapping key for authorized key rotation. It is not zero-knowledge end-to-end encryption; trusted server administrators can potentially access files. TLS is required if using beyond localhost.
- RSA and test-device keys are non-extractable WebCrypto keys held in the original browser IndexedDB. No private-key recovery/export is implemented. Clearing site storage or losing the browser profile can permanently prevent decryption; keep the original profile. Browser/device compromise can bypass security.
- Revocation prevents future envelope release but cannot recall already downloaded plaintext or key material. Old ciphertext deletion is best-effort, and backups may retain it.
- The server logs key release, not whether local decryption succeeded or a user viewed the file. Files are at most 10 MB and processed in memory. Login rate limiting is in-memory. The custom WebAuthn verifier is not an audited general-purpose FIDO2 library. For real deployments use a reviewed authenticator library, TLS, secure cookies, malware scanning, secret lifecycle/backup, durable rate limits, strict IAM, hardened infrastructure and professional security testing.
- Flask's built-in development server is for local academic use. A real deployment needs a production WSGI server and HTTPS.
- MySQL/MinIO setup is implemented; verify against your actual local services and credentials. Automated tests run in SQLite demonstration mode in the available environment.
