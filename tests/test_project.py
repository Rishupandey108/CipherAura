import io
import json
import tempfile
import unittest
from pathlib import Path
import cbor2
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding, utils
from app import create_app, COOKIE
from database import one, execute, get_db
from security import (b64, unb64, seal, open_sealed, file_aad, master_aad, digest, sha, wrap,
                      public_spki, challenge_value, register_webauthn, verify_webauthn)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets

def sign_raw(key, challenge):
    der = key.sign(unb64(challenge), ec.ECDSA(hashes.SHA256()))
    r,s = utils.decode_dss_signature(der)
    return b64(r.to_bytes(32,"big")+s.to_bytes(32,"big"))

def unwrap(private, payload):
    key = private.decrypt(unb64(payload["envelope"]), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    cipher = unb64(payload["ciphertext"])
    assert digest(cipher) == payload["cipher_hash"]
    return open_sealed(key, unb64(payload["iv"]), cipher, file_aad(payload["file_id"], payload["version"]))

class CryptoTests(unittest.TestCase):
    def test_aes_tamper_and_aad(self):
        key = secrets.token_bytes(32); plain = b"test data"; aad = file_aad("id", 1)
        iv, cipher = seal(key, plain, aad)
        self.assertEqual(plain, open_sealed(key, iv, cipher, aad))
        self.assertNotEqual(plain, cipher)
        with self.assertRaises(InvalidTag):
            open_sealed(key, iv, cipher, file_aad("id", 2))
        with self.assertRaises(InvalidTag):
            open_sealed(key, iv, cipher[:-1] + bytes([cipher[-1] ^ 1]), aad)

    def test_binding(self):
        a = challenge_value("u", "f", 1, "hash", "d", "n")
        self.assertNotEqual(a, challenge_value("u", "f", 2, "hash", "d", "n"))
        self.assertNotEqual(a, challenge_value("u", "f", 1, "hash2", "d", "n"))
        self.assertNotEqual(a, challenge_value("u", "f", 1, "hash", "d", "n2"))

    def test_webauthn_synthetic_authenticator(self):
        private = ec.generate_private_key(ec.SECP256R1())
        pub = private.public_key().public_numbers()
        cred = secrets.token_bytes(32)
        challenge = b64(secrets.token_bytes(32))
        rp = "localhost"; origin = "http://localhost:5000"
        cose = cbor2.dumps({1:2,3:-7,-1:1,-2:pub.x.to_bytes(32,"big"),-3:pub.y.to_bytes(32,"big")})
        ad = sha(rp.encode()) + bytes([0x45]) + bytes(4) + bytes(16) + len(cred).to_bytes(2,"big") + cred + cose
        create = b64(json.dumps({"type":"webauthn.create","challenge":challenge,"origin":origin}).encode())
        att = b64(cbor2.dumps({"fmt":"none","attStmt":{},"authData":ad}))
        cid, key, count = register_webauthn(dict(client_data=create,attestation_object=att,credential_id=b64(cred)),challenge,origin,rp)
        self.assertEqual(key,public_spki(private.public_key()))
        client = json.dumps({"type":"webauthn.get","challenge":challenge,"origin":origin}).encode()
        auth = sha(rp.encode()) + bytes([5]) + (1).to_bytes(4,"big")
        sig = private.sign(auth+sha(client),ec.ECDSA(hashes.SHA256()))
        proof = dict(credential_id=cid,client_data=b64(client),authenticator_data=b64(auth),signature=b64(sig))
        device = dict(credential_id=cid,public_key=key,sign_count=count)
        self.assertEqual(1,verify_webauthn(proof,challenge,origin,rp,device))
        with self.assertRaises(ValueError): verify_webauthn(proof,challenge,"https://example.test",rp,device)
        with self.assertRaises(ValueError): verify_webauthn(proof,"different",origin,rp,device)
        with self.assertRaises(ValueError): verify_webauthn(dict(proof,authenticator_data=b64(auth[:32]+b"\x01"+auth[33:])),challenge,origin,rp,device)
        with self.assertRaises(ValueError): verify_webauthn(proof,challenge,origin,rp,dict(device,sign_count=1))

class FlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.app = create_app({"TESTING":True,"DB_ENGINE":"sqlite","SQLITE_PATH":str(root/"test.db"),
                              "STORAGE_MODE":"local","STORAGE_PATH":str(root/"objects"),"MASTER_PATH":str(root/"master.key"),
                              "MASTER_KEY":"","ADMIN_PASSWORD":"Admin@12345!","DEMO_AUTH":True,"APP_ORIGIN":"http://localhost:5000"})
    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def post(self, c, path, data, status=200):
        r=c["client"].post(path,json=data,headers={"X-CSRF-Token":c["csrf"]})
        self.assertEqual(status,r.status_code,r.get_json())
        return r.get_json()

    def account(self, name):
        client=self.app.test_client()
        info=client.get("/api/session").get_json()
        c=dict(client=client,csrf=info["csrf"])
        self.post(c,"/api/register",dict(username=name,full_name=name+" User",email=name+"@example.test",phone="9876543210",organization="Engineering College",department="Cybersecurity",city="Hyderabad",state="Telangana",country="India",password="StrongPassword!123",confirm_password="StrongPassword!123"))
        old=client.get_cookie(COOKIE).value
        info=self.post(c,"/api/login",dict(username=name,password="StrongPassword!123"))
        self.assertNotEqual(old,client.get_cookie(COOKIE).value)
        c.update(csrf=info["csrf"],uid=info["user"]["id"])
        private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        e=ec.generate_private_key(ec.SECP256R1())
        opt=self.post(c,"/api/devices/options",dict(mode="TEST",label="Test device",rsa_public=public_spki(private.public_key())))
        dev=self.post(c,"/api/devices/complete",dict(device_public=public_spki(e.public_key()),signature=sign_raw(e,opt["challenge"])))
        c.update(rsa=private,ec=e,device=dev["id"])
        return c

    def challenge(self,c,fid,status=200):
        return self.post(c,f"/api/files/{fid}/challenge",dict(device_id=c["device"]),status)

    def proof(self,c,ch):
        return dict(challenge_id=ch["id"],signature=sign_raw(c["ec"],ch["challenge"]))

    def authorize(self,c,fid,proof,status=200):
        return self.post(c,f"/api/files/{fid}/authorize",proof,status)

    def test_full_sharing_workflow(self):
        a=self.account("alice");b=self.account("bob01");c=self.account("carol")
        self.assertEqual(403,a["client"].post("/api/logout").status_code)
        self.assertEqual(403,a["client"].get("/api/admin/users").status_code)
        with a["client"].get("/") as home:
            self.assertEqual(200,home.status_code)
        plain=b"Confidential test file"
        resp=a["client"].post("/api/files",data={"file":(io.BytesIO(plain),"report.txt"),"recipients":[b["uid"],c["uid"]]},headers={"X-CSRF-Token":a["csrf"]})
        self.assertEqual(200,resp.status_code,resp.get_json());fid=resp.get_json()["id"]
        with self.app.app_context():
            f=one("SELECT * FROM files WHERE id=?",(fid,))
            self.assertNotEqual(plain,self.app.extensions["object_store"].get(f["object_key"]))
            get_db().rollback();get_db().close()
        ch=self.challenge(b,fid);proof=self.proof(b,ch);payload=self.authorize(b,fid,proof)
        self.assertEqual(plain,unwrap(b["rsa"],payload))
        with self.assertRaises(ValueError): unwrap(c["rsa"],payload)
        self.authorize(b,fid,proof,403)
        bad=self.challenge(b,fid);self.authorize(b,fid,self.proof(c,bad),403);self.authorize(b,fid,self.proof(b,bad),403)
        expired=self.challenge(b,fid)
        with self.app.app_context():
            execute("UPDATE challenges SET expires_at=0 WHERE id=?",(expired["id"],));get_db().commit();get_db().close()
        self.authorize(b,fid,self.proof(b,expired),403)
        stale=self.challenge(b,fid)
        self.post(a,f"/api/files/{fid}/revoke",{"recipient_id":b["uid"]})
        self.authorize(b,fid,self.proof(b,stale),403);self.challenge(b,fid,403)
        self.assertEqual([],b["client"].get("/api/files").get_json())
        ch2=self.challenge(c,fid);p2=self.authorize(c,fid,self.proof(c,ch2));self.assertEqual(2,p2["version"])
        self.assertEqual(plain,unwrap(c["rsa"],p2));self.assertNotEqual(payload["cipher_hash"],p2["cipher_hash"])
        self.assertNotEqual(payload["envelope"],p2["envelope"])
        self.post(b,f"/api/files/{fid}/share",{"recipient_id":b["uid"]},403)
        r=a["client"].post(f"/api/files/{fid}/version",data={"file":(io.BytesIO(b"replacement"),"v2.txt")},headers={"X-CSRF-Token":a["csrf"]})
        self.assertEqual(200,r.status_code,r.get_json())
        ch3=self.challenge(c,fid);p3=self.authorize(c,fid,self.proof(c,ch3));self.assertEqual(3,p3["version"]);self.assertEqual(b"replacement",unwrap(c["rsa"],p3))
        self.assertTrue(any(x["event_type"]=="REVOKE_ROTATE" for x in a["client"].get("/api/audit").get_json()))
        self.post(b,"/api/logout",{})
        self.assertEqual(401,b["client"].get("/api/files").status_code)

    def test_admin_login(self):
        c=self.app.test_client()
        info=c.get("/api/session").get_json();client={"client":c,"csrf":info["csrf"]}
        logged=self.post(client,"/api/login",{"username":"admin","password":"Admin@12345!"})
        self.assertEqual("ADMIN",logged["user"]["role"]);self.assertEqual(200,c.get("/api/admin/stats").status_code)

if __name__=="__main__": unittest.main()
