"""Optional real-browser UI regression test. Requires Playwright and Chromium.
Runs against an isolated local SQLite demo. No SMTP or real account data is used.
Set BROWSER_EXECUTABLE for an installed Chromium binary.
"""
import os, sys, tempfile, threading, re, email
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright, expect
from app import create_app
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    app=create_app({'TESTING':True,'DB_ENGINE':'sqlite','SQLITE_PATH':str(root/'test.db'),'STORAGE_MODE':'local','STORAGE_PATH':str(root/'objects'),'MASTER_PATH':str(root/'master.key'),'MASTER_KEY':'','ADMIN_PASSWORD':'Admin@12345!','DEMO_AUTH':True,'BIND_ADDRESS':'127.0.0.1','RESET_DELIVERY':'local','RESET_OUTBOX_PATH':str(root/'outbox'),'APP_ORIGIN':'http://localhost:5000','APP_RP_ID':'localhost'})
    server=make_server('127.0.0.1',0,app,threaded=True);base=f'http://localhost:{server.server_port}';app.config['APP_ORIGIN']=base;thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        with sync_playwright() as p:
            args={'headless':True,'args':['--no-sandbox','--disable-dev-shm-usage','--disable-gpu']}
            if os.getenv('BROWSER_EXECUTABLE'):args['executable_path']=os.environ['BROWSER_EXECUTABLE']
            browser=p.chromium.launch(**args);context=browser.new_context(viewport={'width':1440,'height':900},accept_downloads=True);page=context.new_page();errors=[];page.on('pageerror',lambda e:errors.append(str(e)));page.on('dialog',lambda d:d.accept())
            page.goto(base);expect(page.get_by_role('heading',name='Sign in to CipherAura')).to_be_visible();expect(page).to_have_title('CipherAura | Secure File Sharing')
            password=page.locator('input[name=password]');password.fill('CheckVisibility123!');page.get_by_role('button',name='Show password').click();expect(password).to_have_attribute('type','text');expect(password).to_have_value('CheckVisibility123!');page.get_by_role('button',name='Hide password').click();expect(password).to_have_attribute('type','password')
            page.get_by_role('button',name='Create account',exact=True).click();inputs=dict(full_name='Browser Student',username='browseruser',email='browseruser@example.test',phone='9876543210',organization='Engineering College',department='CSE',city='Hyderabad',state='Telangana',country='India',password='OriginalPassword!123',confirm_password='OriginalPassword!123')
            for k,v in inputs.items():page.locator(f'input[name="{k}"]').fill(v)
            page.get_by_role('button',name='Show password',exact=True).click();page.get_by_role('button',name='Show confirm password').click();expect(page.locator('input[name=password]')).to_have_attribute('type','text');expect(page.locator('input[name=confirm_password]')).to_have_attribute('type','text');page.get_by_role('button',name='Create account',exact=True).last.click();expect(page.get_by_role('heading',name='Sign in to CipherAura')).to_be_visible()
            def login(pw):
                page.locator('input[name=username]').fill('browseruser');page.locator('input[name=password]').fill(pw);page.get_by_role('button',name='Sign in securely').click();expect(page.get_by_role('heading',name='Welcome, Browser.')).to_be_visible(timeout=20000)
            login('OriginalPassword!123');page.get_by_role('button',name='Device security').click();page.locator('select').select_option('TEST');page.get_by_role('button',name='Enroll secure device').click();expect(page.get_by_text('Secure device enrolled successfully.')).to_be_visible(timeout=25000)
            page.get_by_role('button',name='Upload & encrypt').click();page.locator('input[type=file]').set_input_files({'name':'recovery-file.txt','mimeType':'text/plain','buffer':b'Existing encrypted file survives password reset.'});page.get_by_role('button',name=re.compile('Encrypt')).last.click();expect(page.get_by_text('File encrypted and shared.')).to_be_visible(timeout=20000)
            page.get_by_role('button',name='Sign out').click();expect(page.get_by_role('heading',name='Sign in to CipherAura')).to_be_visible();page.get_by_role('button',name='Forgot password?').click();expect(page.get_by_role('heading',name='Forgot your password?')).to_be_visible();page.locator('input[name=email]').fill('browseruser@example.test');page.get_by_role('button',name='Send reset link').click();expect(page.get_by_text(re.compile('If that email belongs'))).to_be_visible();msgs=list((root/'outbox').glob('*.eml'));assert len(msgs)==1
            msg=email.message_from_bytes(msgs[0].read_bytes());link=re.search(r'http://localhost:\d+/#reset=[A-Za-z0-9_-]{43}',msg.get_payload(decode=True).decode()).group(0);page.goto(link);expect(page.get_by_role('heading',name='Create a new password')).to_be_visible();page.locator('input[name=password]').fill('NewBrowserPassword!123');page.locator('input[name=confirm_password]').fill('NewBrowserPassword!123');page.get_by_role('button',name='Show new password',exact=True).click();page.get_by_role('button',name='Show confirm new password').click();expect(page.locator('input[name=password]')).to_have_attribute('type','text');expect(page.locator('input[name=confirm_password]')).to_have_attribute('type','text');page.get_by_role('button',name='Reset password',exact=True).click();expect(page.get_by_text('Password reset successfully. Sign in with your new password.')).to_be_visible();login('NewBrowserPassword!123')
            page.get_by_role('button',name='My files',exact=True).click();page.get_by_role('button',name='Download recovery-file.txt').click();with_download=page.expect_download(timeout=25000)
            with with_download as d:page.get_by_role('button',name='Verify & decrypt').click()
            assert Path(d.value.path()).read_bytes()==b'Existing encrypted file survives password reset.'
            expect(page.get_by_text('File decrypted locally and downloaded.')).to_be_visible();page.get_by_role('button',name='My profile').click()
            for name,label in [('current_password','current password'),('password','new password'),('confirm_password','confirm password')]:
                page.locator(f'input[name={name}]').fill('TestVisibilty123!');page.get_by_role('button',name='Show '+label,exact=True).click();expect(page.locator(f'input[name={name}]')).to_have_attribute('type','text');page.get_by_role('button',name='Hide '+label,exact=True).click();expect(page.locator(f'input[name={name}]')).to_have_attribute('type','password')
            page.get_by_role('button',name='Sign out').click();page.set_viewport_size({'width':390,'height':844});expect(page.get_by_role('heading',name='Sign in to CipherAura')).to_be_visible();page.get_by_role('button',name='Forgot password?').click();expect(page.get_by_role('heading',name='Forgot your password?')).to_be_visible();assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth+1');assert not errors,errors
            print('BROWSER RECOVERY PASS: branding, 8 password fields, registration, enrollment, local reset email, token-link UI, reset/login, existing encrypted file download, mobile layout; no JavaScript runtime errors.')
            browser.close()
    finally:server.shutdown();thread.join(timeout=5)
