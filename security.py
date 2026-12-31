"""AES-GCM, RSA-OAEP, file-bound challenge signatures and WebAuthn ES256."""
import base64
import hashlib
import hmac
import io
import json
import os
import secrets
from pathlib import Path
import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def unb64(value):
    if not isinstance(value, str):
        raise ValueError("Expected base64url")
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)

def sha(data):
    return hashlib.sha256(data).digest()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def seal(key, plaintext, aad):
    iv = secrets.token_bytes(12)
    return iv, AESGCM(key).encrypt(iv, plaintext, aad)

def open_sealed(key, iv, ciphertext, aad):
    return AESGCM(key).decrypt(iv, ciphertext, aad)

def file_aad(fid, version):
    return f"securevault:file:{fid}:{version}".encode()

def master_aad(fid, version):
    return f"securevault:dek:{fid}:{version}".encode()

def challenge_value(user, fid, version, cipher_hash, device, nonce):
    return b64(sha("\n".join(["securevault-auth-v1", user, fid, str(version), cipher_hash, device, nonce]).encode()))

def rsa_key(value):
    key = serialization.load_der_public_key(unb64(value))
    if not isinstance(key, rsa.RSAPublicKey) or not 2048 <= key.key_size <= 4096:
        raise ValueError("Invalid RSA key")
    return key

def ec_key(value):
    key = serialization.load_der_public_key(unb64(value))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Expected P-256 key")
    return key

def public_spki(key):
    return b64(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))

def wrap(public, dek):
    return b64(rsa_key(public).encrypt(dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)))

def verify_signature(key, data, signature, raw=False):
    if raw:
        if len(signature) != 64:
            raise ValueError("Invalid raw signature length")
        signature = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    key.verify(signature, data, ec.ECDSA(hashes.SHA256()))

def client_data(encoded, expected, kind, origin):
    raw = unb64(encoded)
    doc = json.loads(raw)
    if (doc.get("type") != kind or doc.get("challenge") != expected or doc.get("origin") != origin or doc.get("crossOrigin", False)):
        raise ValueError("Invalid origin or challenge")
    return raw

def auth_data(raw, rp, registration):
    if len(raw) < 37 or not hmac.compare_digest(raw[:32], sha(rp.encode())):
        raise ValueError("Invalid relying party")
    flags = raw[32]
    if not flags & 1 or not flags & 4 or bool(flags & 64) != registration:
        raise ValueError("Authenticator user verification required")
    return int.from_bytes(raw[33:37], "big")

def register_webauthn(body, challenge, origin, rp):
    client_data(body["client_data"], challenge, "webauthn.create", origin)
    att = cbor2.loads(unb64(body["attestation_object"]))
    if att.get("fmt") != "none" or att.get("attStmt") != {}:
        raise ValueError("Expected none attestation")
    raw = att["authData"]
    counter = auth_data(raw, rp, True)
    if len(raw) < 55:
        raise ValueError("Invalid attestation")
    length = int.from_bytes(raw[53:55], "big")
    if not 1 <= length <= 512 or 55 + length >= len(raw):
        raise ValueError("Invalid credential ID")
    credential = b64(raw[55:55 + length])
    if credential != body["credential_id"]:
        raise ValueError("Credential ID mismatch")
    cose = cbor2.CBORDecoder(io.BytesIO(raw[55 + length:])).decode()
    if cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1 or len(cose[-2]) != 32 or len(cose[-3]) != 32:
        raise ValueError("Expected ES256/P-256")
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"), ec.SECP256R1()).public_key()
    return credential, public_spki(key), counter

def verify_webauthn(body, challenge, origin, rp, device):
    if body["credential_id"] != device["credential_id"]:
        raise ValueError("Credential mismatch")
    client = client_data(body["client_data"], challenge, "webauthn.get", origin)
    raw = unb64(body["authenticator_data"])
    counter = auth_data(raw, rp, False)
    if device["sign_count"] and counter <= device["sign_count"]:
        raise ValueError("Authenticator counter not increasing")
    verify_signature(ec_key(device["public_key"]), raw + sha(client), unb64(body["signature"]))
    return counter

def master_key(config):
    configured = config["MASTER_KEY"]
    if configured:
        key = unb64(configured)
    elif config["DB_ENGINE"] == "sqlite":
        path = Path(config["MASTER_PATH"])
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(b64(secrets.token_bytes(32)))
            except FileExistsError:
                pass
        key = unb64(path.read_text().strip())
    else:
        raise RuntimeError("Set MASTER_KEY to a generated 32-byte base64url master key. Back it up.")
    if len(key) != 32:
        raise RuntimeError("MASTER_KEY must decode to exactly 32 bytes")
    return key
