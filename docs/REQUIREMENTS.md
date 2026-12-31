# Requirements traceability
Source: uploaded Batch 4 project details, "Secure File Sharing Using Advanced Encryption Techniques".

| Requirement | Implemented workflow | Source |
|---|---|---|
| 1. User Registration and Profile Management | 11 registration fields, unique username/email, scrypt password hashing, login/logout, edit profile and password, public key enrollment | app.py; frontend/src/main.jsx |
| 2. File Upload and Encryption | File selection/drag-and-drop, 10 MB validation, fresh 32-byte AES key, random 12-byte IV, AES-256-GCM with authenticated file ID/version, SHA-256 | app.py; security.py; storage.py |
| 3. Biometric Verification and Template Protection | Native WebAuthn platform authenticator with UV required and registered P-256 public key. OS may use fingerprint/face/PIN. No raw biometric acquisition or storage. Optional software ECDSA test mode explicitly labeled | security.py; app.py; frontend/src/api.js |
| 4. File-Bound Authorization Challenge | Recipient, file ID, version, ciphertext hash, device ID, random nonce, SHA-256 challenge, 90-second expiry, single-use database row | app.py; security.py |
| 5. Key Management and Release | Fresh DEK; RSA-OAEP SHA-256 envelope per recipient; master AES-GCM wrap for rotation; release only matching envelope and ciphertext after signed proof | app.py; security.py; frontend/src/api.js |
| 6. Access Control, Revocation, Key Rotation | Owner-only manage permissions; share; revoke; re-encrypt with fresh DEK/IV; version increment; regenerate all remaining envelopes; invalidate outstanding challenges | app.py |
| 7. Download, Decryption, Audit | Native device proof/test signature, SHA-256 validation, WebCrypto RSA unwrap then AES-GCM local browser decryption, history and admin monitoring | app.py; frontend/src/api.js |
| 8. One-time file/version challenge | Single-use, nonce, expiry, re-issue/invalidate, transaction locks | app.py |
| 9. Recipient-specific encrypted envelopes | Unique wrapper per authorized recipient, authorization-filtered response | app.py; security.py |
| 10. Revocation + rotation | Full current-file re-encryption and new grants; future access denied | app.py |
| 11. Validation, integrity, audit | Registration validation, file bounds, SHA-256 server/client, AES-GCM tag, CSRF, server audit | app.py; security.py; frontend/src/api.js |

## User-requested changes and extensions
- Python 3.10-compatible Flask backend replaces document's Java/Spring Boot.
- MySQL 8 via PyMySQL only; optional SQLite isolated demo/test mode.
- Local encrypted object store (simplest) and MinIO implementation.
- 11 registration fields; database-backed sessions with opaque random cookie ID, server-side expiry and session rotation.
- Responsive React UI, original background image, separate admin and user navigation, upload and access management.
- Password updates, file search, audit outcome filtering, dashboard counters.
- Optional CNN intentionally omitted because the document conditions it on compatible fingerprint acquisition/data. No raw fingerprint templates or biometric recognition measurements are invented.

## Architecture
```mermaid
flowchart TD
 A[React browser: sender or recipient] -->|Session cookie + CSRF| B[Flask REST API]
 A --> C[WebCrypto RSA private key<br/>local IndexedDB]
 A --> D[WebAuthn platform authenticator<br/>or labeled test key]
 B --> E[MySQL: users, sessions, devices]
 B --> F[MySQL: files, grants, challenges, audit]
 B --> G[AES-256-GCM + RSA-OAEP + SHA-256]
 G --> H[Private local object store or MinIO]
 G --> I[Server master wrapping key]
```

## Processing sequence
1. Signup, login, enroll RSA public key and WebAuthn credential.
2. Sender uploads plaintext to trusted Flask server over the configured origin.
3. Server makes random DEK and IV, encrypts file with AES-GCM/AAD, hashes ciphertext.
4. Server wraps DEK with each recipient RSA key, wraps it with server master key, stores only ciphertext in private storage and metadata in MySQL.
5. Recipient requests access using an enrolled device. Server locks current file row, validates grant and creates 90-second single-use challenge.
6. Browser confirms challenge binding and authenticates locally, then submits signature (WebAuthn assertion or explicit test proof).
7. Flask consumes challenge and checks expiry, context, current grant, device ownership, origin/RP/UV/signature (WebAuthn), and stored SHA-256 integrity.
8. Server returns recipient-specific envelope, ciphertext and nonce. Browser verifies the hash and uses local private RSA key to unwrap DEK, then AES-GCM decrypts and downloads.
9. Revocation locks file, decrypts with master-wrapped key, encrypts new version with new DEK and IV, rebuilds remaining envelopes, invalidates challenges and removes prior object after commit.

## Database tables
| Table | Purpose |
|---|---|
| users | Registration, scrypt password hashes, role and RSA public key |
| devices | Device public keys, credential ID, verification mode, counter |
| files | Current version metadata, private object identifier, integrity hash, master envelope |
| file_grants | Per-recipient wrapped data key for current file version |
| challenges | One-time nonce, context, expiry, used flag |
| audit_log | Actor, event, outcome, file and timestamp |
| web_sessions | Hashed opaque session ID, expiry, CSRF token, temporary device enrollment |

## API
All APIs use JSON unless stated. First GET /api/session to obtain CSRF and opaque session cookie; include X-CSRF-Token on mutating requests. An authenticated account is required except registration and login.
| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/session | Session data / CSRF token |
| POST | /api/register | Create user account |
| POST | /api/login | Authenticate and rotate session |
| POST | /api/logout | End server-side session |
| PUT | /api/profile | Profile editing |
| PUT | /api/password | Password update |
| GET | /api/recipients | Enrolled recipients |
| GET | /api/devices | Registered devices |
| POST | /api/devices/options | Begin device registration |
| POST | /api/devices/complete | Verify registration and store keys |
| GET | /api/files | Current owned/received files |
| POST | /api/files | Multipart upload: file, recipients |
| GET | /api/files/{id}/permissions | Owner permissions |
| POST | /api/files/{id}/share | Add recipient |
| POST | /api/files/{id}/revoke | Revoke and rotate |
| POST | /api/files/{id}/version | Multipart replacement file |
| POST | /api/files/{id}/challenge | Issue authorization challenge |
| POST | /api/files/{id}/authorize | Verify proof and release envelope/ciphertext |
| GET | /api/audit | Scoped audit trail |
| GET | /api/admin/users | Admin user directory |
| GET | /api/admin/stats | Admin aggregate metrics |

## CipherAura account recovery updates
| Requirement | Implementation |
|---|---|
| Project name CipherAura | Login, admin/user workspace, title, footer, WebAuthn display name |
| Forgot Password | POST /api/password/forgot, generic replies, rate limits, registered email, SMTP or private local demo EML delivery |
| Reset Password | POST /api/password/reset, 256-bit random token, SHA-256 token hash, 15-minute expiry, single-use, scrypt password, session/challenge revocation |
| Show password while typing | Accessible show/hide eye control in login, registration, reset and profile password fields; masked by default |
| Backwards compatibility | Original encryption AAD, database identifiers, browser key store and cookies preserved; password_resets table auto-created |
