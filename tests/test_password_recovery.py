"""Regression tests for CipherAura password recovery, using email mocks/local outbox only."""
import email
import io
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from app import create_app, COOKIE, now
from database import one, execute, get_db
from security import digest
from password_reset import delivery_mode, deliver

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name)
        self.app=create_app({'TESTING':True,'DB_ENGINE':'sqlite','SQLITE_PATH':str(self.root/'db.sqlite'),'STORAGE_MODE':'local','STORAGE_PATH':str(self.root/'objects'),'MASTER_PATH':str(self.root/'master.key'),'MASTER_KEY':'','DEMO_AUTH':True,'ADMIN_PASSWORD':'Admin@12345!','ADMIN_EMAIL':'admin-recovery@example.test','BIND_ADDRESS':'127.0.0.1','APP_ORIGIN':'http://localhost:5000','RESET_DELIVERY':'local','RESET_OUTBOX_PATH':str(self.root/'outbox')})
        self.client=self.app.test_client();self.csrf=self.client.get('/api/session').get_json()['csrf']
    def post(self,path,body,client=None,csrf=None,status=200):
        r=(client or self.client).post(path,json=body,headers={'X-CSRF-Token':csrf or self.csrf});self.assertEqual(r.status_code,status,r.get_json());return r.get_json()
    def register(self,name='recoveruser'):
        self.post('/api/register',dict(username=name,email=name+'@example.test',full_name='Recovery User',phone='9876543210',organization='Engineering College',department='CSE',city='Hyderabad',state='Telangana',country='India',password='OriginalPassword!123',confirm_password='OriginalPassword!123'))
    def login(self,name,password='OriginalPassword!123'):
        c=self.app.test_client();csrf=c.get('/api/session').get_json()['csrf'];r=self.post('/api/login',{'username':name,'password':password},c,csrf);return c,r
    def outbox(self):return sorted((self.root/'outbox').glob('reset-*.eml'),key=lambda p:p.stat().st_mtime_ns)
    def latest_token(self):
        msg=email.message_from_bytes(self.outbox()[-1].read_bytes());self.assertIn('CipherAura',msg['Subject']);return re.search(r'http://localhost:5000/#reset=([A-Za-z0-9_-]{43})',msg.get_payload(decode=True).decode()).group(1)
    def database(self,fn):
        with self.app.app_context():
            answer=fn();get_db().commit();get_db().close();return answer
    def test_reset_end_to_end_and_replay(self):
        self.register();old_client,old_login=self.login('recoveruser');actor=old_login['user']['id'];self.assertEqual(self.client.get('/api/session').get_json()['reset_delivery'],'local')
        unknown=self.post('/api/password/forgot',{'email':'unknown@example.test'});self.assertEqual(len(self.outbox()),0)
        response=self.post('/api/password/forgot',{'email':'recoveruser@example.test'});self.assertEqual(unknown,response);token=self.latest_token();self.assertNotIn(token,str(response))
        row=self.database(lambda:one('SELECT * FROM password_resets WHERE user_id=?',(actor,)));self.assertEqual(row['token_hash'],digest(token.encode()));self.assertEqual(row['used'],0);self.assertEqual(row['expires_at']-row['created_at'],900000)
        # A second request during cooldown must not create a new message or invalidate the first.
        self.post('/api/password/forgot',{'email':'recoveruser@example.test'});self.assertEqual(len(self.outbox()),1)
        self.post('/api/password/reset',{'token':token,'password':'short','confirm_password':'short'},status=400)
        self.assertEqual(self.client.post('/api/password/reset',json={'token':token,'password':'NewStrongPassword!123','confirm_password':'NewStrongPassword!123'}).status_code,403)
        result=self.post('/api/password/reset',{'token':token,'password':'NewStrongPassword!123','confirm_password':'NewStrongPassword!123'});self.csrf=result['csrf'];self.assertIsNone(result['user']);self.assertEqual(old_client.get('/api/files').status_code,401)
        self.post('/api/password/reset',{'token':token,'password':'AnotherStrongPassword!123','confirm_password':'AnotherStrongPassword!123'},status=400)
        self.post('/api/login',{'username':'recoveruser','password':'OriginalPassword!123'},status=401)
        self.assertEqual(self.post('/api/login',{'username':'recoveruser','password':'NewStrongPassword!123'})['user']['id'],actor)
    def test_expiration_and_reissue(self):
        self.register();self.post('/api/password/forgot',{'email':'recoveruser@example.test'});first=self.latest_token();self.database(lambda:execute('UPDATE password_resets SET expires_at=0,created_at=? WHERE token_hash=?',(now()-61000,digest(first.encode()))));
        self.post('/api/password/reset',{'token':first,'password':'NewStrongPassword!123','confirm_password':'NewStrongPassword!123'},status=400)
        self.post('/api/password/forgot',{'email':'recoveruser@example.test'});second=self.latest_token();self.assertNotEqual(first,second);self.post('/api/password/reset',{'token':second,'password':'NewStrongPassword!123','confirm_password':'NewStrongPassword!123'})
    def test_password_change_invalidates_reset(self):
        self.register();client,login=self.login('recoveruser');self.post('/api/password/forgot',{'email':'recoveruser@example.test'});token=self.latest_token()
        r=client.put('/api/password',json={'current_password':'OriginalPassword!123','password':'ChangePassword123!','confirm_password':'ChangePassword123!'},headers={'X-CSRF-Token':login['csrf']});self.assertEqual(r.status_code,200,r.get_json());self.post('/api/password/reset',{'token':token,'password':'NewStrongPassword!123','confirm_password':'NewStrongPassword!123'},status=400)
    def test_admin_recovery_email(self):
        self.post('/api/password/forgot',{'email':'admin-recovery@example.test'});token=self.latest_token();result=self.post('/api/password/reset',{'token':token,'password':'NewAdminPassword!123','confirm_password':'NewAdminPassword!123'});self.csrf=result['csrf'];self.assertEqual(self.post('/api/login',{'username':'admin','password':'NewAdminPassword!123'})['user']['role'],'ADMIN')
    def test_local_outbox_restriction_and_rate_limit(self):
        config=dict(self.app.config);config['BIND_ADDRESS']='0.0.0.0';self.assertEqual(delivery_mode(config),'disabled');config['BIND_ADDRESS']='127.0.0.1';config['DB_ENGINE']='mysql';self.assertEqual(delivery_mode(config),'local');config['DEMO_AUTH']=False;self.assertEqual(delivery_mode(config),'disabled')
        for i in range(10):self.post('/api/password/forgot',{'email':f'unknown{i}@example.test'})
        self.post('/api/password/forgot',{'email':'unknown11@example.test'},status=429)
    def test_smtp_tls_and_failure_invalidation(self):
        config=dict(self.app.config);config.update(RESET_DELIVERY='smtp',SMTP_HOST='mail.example.test',SMTP_PORT=587,SMTP_SECURITY='starttls',SMTP_FROM='sender@example.test',SMTP_USERNAME='sender@example.test',SMTP_PASSWORD='secret')
        fake=MagicMock();fake.__enter__.return_value=fake
        with patch('password_reset.smtplib.SMTP',return_value=fake):deliver(config,'recoveruser@example.test','A'*43)
        fake.starttls.assert_called_once();fake.login.assert_called_once();fake.send_message.assert_called_once();self.assertIn('/#reset=',fake.send_message.call_args.args[0].get_content())
        self.register()
        with patch('password_reset.deliver',side_effect=RuntimeError('mock delivery failure')):self.post('/api/password/forgot',{'email':'recoveruser@example.test'})
        row=self.database(lambda:one('SELECT * FROM password_resets'));self.assertEqual(row['used'],1);self.assertEqual(len(self.outbox()),0)

if __name__=='__main__':unittest.main()
