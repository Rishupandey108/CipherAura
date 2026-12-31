let csrf='';
export async function api(path, method='GET', body){
 const headers={}; if(method!=='GET') headers['X-CSRF-Token']=csrf;
 if(body!==undefined && !(body instanceof FormData)){headers['Content-Type']='application/json';body=JSON.stringify(body)}
 const res=await fetch('/api'+path,{method,headers,body,credentials:'same-origin'});
 const data=await res.json().catch(()=>({message:'Unexpected server response.'}));
 if(!res.ok){const error=new Error(data.message||'Request failed');error.status=res.status;throw error}
 if(data.csrf)csrf=data.csrf;return data;
}
export const encode=bytes=>{
 const a=new Uint8Array(bytes);let s='';for(let i=0;i<a.length;i+=8192)s+=String.fromCharCode(...a.subarray(i,i+8192));return btoa(s).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
};
export const decode=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const utf=s=>new TextEncoder().encode(s);
async function db(){return new Promise((resolve,reject)=>{const r=indexedDB.open('securevault-keys-v1',1);r.onupgradeneeded=()=>r.result.createObjectStore('keys');r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}
async function storeKey(name,value){const d=await db();return new Promise((resolve,reject)=>{const t=d.transaction('keys','readwrite');t.objectStore('keys').put(value,name);t.oncomplete=()=>{d.close();resolve()};t.onerror=()=>{d.close();reject(t.error)}})}
export async function getKey(name){const d=await db();return new Promise((resolve,reject)=>{const r=d.transaction('keys').objectStore('keys').get(name);r.onsuccess=()=>{d.close();resolve(r.result)};r.onerror=()=>{d.close();reject(r.error)}})}
function secure(){if(!window.isSecureContext||!crypto.subtle)throw new Error('Use http://localhost:5000 or HTTPS for cryptographic operations.')}
export async function enroll(user,label,mode){
 secure();let keys=await getKey('rsa:'+user.id);
 if(!keys){
  if(user.key_ready)throw new Error('This account was enrolled in a different browser profile. Return to the original browser.');
  keys=await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},false,['encrypt','decrypt']);
  await storeKey('rsa:'+user.id,keys);
 }
 const rsa_public=encode(await crypto.subtle.exportKey('spki',keys.publicKey));
 const options=await api('/devices/options','POST',{label,mode,rsa_public});
 let proof,deviceKey;
 if(mode==='WEBAUTHN'){
  if(!window.PublicKeyCredential)throw new Error('WebAuthn is not supported in this browser.');
  const credential=await navigator.credentials.create({publicKey:{challenge:decode(options.challenge),rp:{name:'CipherAura',id:options.rpId},user:{id:decode(options.userId),name:options.username,displayName:user.full_name},pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required',residentKey:'preferred'},attestation:'none',timeout:100000}});
  if(!credential)throw new Error('Device enrollment cancelled.');
  proof={credential_id:encode(credential.rawId),client_data:encode(credential.response.clientDataJSON),attestation_object:encode(credential.response.attestationObject)};
 }else{
  deviceKey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  proof={device_public:encode(await crypto.subtle.exportKey('spki',deviceKey.publicKey)),signature:encode(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},deviceKey.privateKey,decode(options.challenge)))};
 }
 const device=await api('/devices/complete','POST',proof);
 if(deviceKey)await storeKey('device:'+device.id,deviceKey.privateKey);
 return device;
}
export async function download(user,file,device,onStage){
 secure();
 const rsa=await getKey('rsa:'+user.id);if(!rsa)throw new Error('Recipient private key is missing. Use the browser where you enrolled this account.');
 onStage('Requesting a fresh authorization challenge…');
 const c=await api('/files/'+file.id+'/challenge','POST',{device_id:device.id});
 if(c.file_id!==file.id||c.version!==file.version_no||c.cipher_hash!==file.cipher_hash||c.device_id!==device.id)throw new Error('File version changed. Refresh and try again.');
 const expected=encode(await crypto.subtle.digest('SHA-256',utf(['securevault-auth-v1',user.id,file.id,c.version,c.cipher_hash,device.id,c.nonce].join('\n'))));
 if(expected!==c.challenge||c.expires_at<Date.now())throw new Error('Invalid or expired authorization challenge.');
 let proof;
 if(c.mode==='WEBAUTHN'){
  onStage('Complete your operating system verification prompt…');
  const cred=await navigator.credentials.get({publicKey:{challenge:decode(c.challenge),rpId:c.rpId,allowCredentials:[{type:'public-key',id:decode(c.credential_id)}],userVerification:'required',timeout:80000}});
  if(!cred)throw new Error('Device verification cancelled.');
  proof={credential_id:encode(cred.rawId),client_data:encode(cred.response.clientDataJSON),authenticator_data:encode(cred.response.authenticatorData),signature:encode(cred.response.signature)};
 }else{
  onStage('Signing challenge with the local test key (not biometric)…');
  if(!window.confirm('Test mode: sign this one-time challenge with the browser test device key? This is not fingerprint verification.'))throw new Error('Test verification cancelled.');
  const key=await getKey('device:'+device.id);if(!key)throw new Error('This test device key is not stored in this browser.');
  proof={signature:encode(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,decode(c.challenge)))};
 }
 onStage('Validating signed challenge and releasing encrypted content…');
 const result=await api('/files/'+file.id+'/authorize','POST',{challenge_id:c.id,...proof});
 if(result.file_id!==file.id||result.version!==c.version||result.cipher_hash!==c.cipher_hash)throw new Error('Released content does not match authorized version.');
 const cipher=decode(result.ciphertext);
 const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',cipher)),b=>b.toString(16).padStart(2,'0')).join('');
 if(hash!==result.cipher_hash)throw new Error('Ciphertext integrity verification failed.');
 onStage('Decrypting locally with your recipient private key…');
 const raw=await crypto.subtle.decrypt({name:'RSA-OAEP'},rsa.privateKey,decode(result.envelope));
 const dek=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);new Uint8Array(raw).fill(0);
 const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:decode(result.iv),additionalData:utf('securevault:file:'+file.id+':'+result.version),tagLength:128},dek,cipher);
 const url=URL.createObjectURL(new Blob([plain],{type:'application/octet-stream'}));const a=document.createElement('a');a.href=url;a.download=result.filename;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);new Uint8Array(plain).fill(0);
 onStage('Integrity verified. Decrypted file downloaded.');
}
