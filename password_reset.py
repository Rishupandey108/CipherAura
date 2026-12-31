"""Deliver password-reset links without exposing credentials in the browser/API.
Local outbox is explicitly restricted to private loopback classroom demo mode.
"""
from email.message import EmailMessage
from email.headerregistry import Address
from pathlib import Path
from urllib.parse import urlsplit
import os, re, secrets, smtplib, ssl, time

RESET_MESSAGE = 'If that email belongs to an account, password-reset instructions will be sent. Check your inbox.'

def valid_email(value):
    return isinstance(value,str) and len(value)<=120 and bool(re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", value))

def delivery_mode(config):
    mode=config.get('RESET_DELIVERY','disabled')
    if mode=='local':
        if config.get('DEMO_AUTH') and config.get('BIND_ADDRESS') in ('localhost','127.0.0.1','::1'):
            return 'local'
        return 'disabled'
    if mode=='smtp' and config.get('SMTP_HOST') and valid_email(config.get('SMTP_FROM','')) and config.get('SMTP_SECURITY') in ('starttls','ssl'):
        return 'smtp'
    return 'disabled'

def reset_link(config, token):
    origin=str(config['APP_ORIGIN']).rstrip('/')
    parts=urlsplit(origin)
    if parts.scheme not in ('http','https') or not parts.hostname or parts.path or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError('APP_ORIGIN must be a trusted origin without a path.')
    if parts.scheme!='https' and parts.hostname not in ('localhost','127.0.0.1','::1'):
        raise ValueError('Non-local reset links require HTTPS.')
    return origin+'/#reset='+token

def email_message(config,recipient,token):
    if not valid_email(recipient):raise ValueError('Invalid recovery email.')
    link=reset_link(config,token)
    message=EmailMessage();message['Subject']='Reset your CipherAura password';message['To']=Address(addr_spec=recipient);message['From']=Address(display_name='CipherAura',addr_spec=config.get('SMTP_FROM') if delivery_mode(config)=='smtp' else 'no-reply@CipherAura.local')
    message.set_content('A password reset was requested for your CipherAura account.\n\nOpen the following link to select a new password:\n'+link+'\n\nThis link expires in 15 minutes and can only be used once. If you did not request this, ignore this email. Password reset does not change your existing browser encryption keys.\n')
    return message

def deliver(config,recipient,token):
    mode=delivery_mode(config)
    if mode=='disabled':raise RuntimeError('Password recovery delivery is not configured.')
    msg=email_message(config,recipient,token)
    if mode=='local':
        folder=Path(config['RESET_OUTBOX_PATH']).resolve();public=(Path(__file__).resolve().parent/'static').resolve()
        if folder==public or public in folder.parents:raise RuntimeError('Recovery outbox must not be inside publicly served static files.')
        folder.mkdir(parents=True,exist_ok=True,mode=0o700)
        # No inbox is served by Flask; the local operator inspects the EML file.
        # Delete expired private demo messages when a new one is generated.
        for old in folder.glob('reset-*.eml'):
            try:
                if time.time()-old.stat().st_mtime>900:old.unlink()
            except OSError:pass
        target=folder/('reset-'+secrets.token_hex(16)+'.eml')
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as file:file.write(msg.as_bytes())
        return
    context=ssl.create_default_context()
    if config['SMTP_SECURITY']=='ssl':client=smtplib.SMTP_SSL(config['SMTP_HOST'],config['SMTP_PORT'],timeout=10,context=context)
    else:client=smtplib.SMTP(config['SMTP_HOST'],config['SMTP_PORT'],timeout=10)
    with client as mail:
        if config['SMTP_SECURITY']=='starttls':mail.ehlo();mail.starttls(context=context);mail.ehlo()
        if config.get('SMTP_USERNAME'):mail.login(config['SMTP_USERNAME'],config.get('SMTP_PASSWORD',''))
        mail.send_message(msg,from_addr=config['SMTP_FROM'],to_addrs=[recipient])
