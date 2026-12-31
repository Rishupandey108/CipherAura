// Run only against a fresh disposable DEMO_AUTH=true test database. Creates sender and recipient accounts.
const {chromium}=require('playwright');
const fs=require('fs');

(async()=>{
 const browser=await chromium.launch({headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-gpu'],...(process.env.BROWSER_EXECUTABLE?{executablePath:process.env.BROWSER_EXECUTABLE}:{})});
 try{
 const context=await browser.newContext({viewport:{width:1440,height:900},acceptDownloads:true});
 const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept());
 const base=process.env.TEST_URL||'http://localhost:5000';await page.goto(base);await page.getByRole('heading',{name:'Sign in to CipherAura'}).waitFor();

 async function register(name){
  await page.getByRole('button',{name:'Create account',exact:true}).click();
  const inputs={full_name:name+' Student',username:name,email:name+'@example.test',phone:'9876543210',organization:'Engineering College',department:'Cybersecurity',city:'Hyderabad',state:'Telangana',country:'India',password:'VeryStrongPassword!123',confirm_password:'VeryStrongPassword!123'};
  for(const [k,v] of Object.entries(inputs))await page.locator('input[name="'+k+'"]').fill(v);
  await page.getByRole('button',{name:'Create account',exact:true}).last().click();await page.getByRole('heading',{name:'Sign in to CipherAura'}).waitFor();
 }
 async function login(name){await page.locator('input[name=username]').fill(name);await page.getByPlaceholder('Enter password').fill('VeryStrongPassword!123');await page.getByRole('button',{name:'Sign in securely'}).click();await page.getByRole('heading',{name:'Welcome, '+name+'.'}).waitFor();}
 async function logout(){await page.getByRole('button',{name:'Sign out'}).click();await page.getByRole('heading',{name:'Sign in to CipherAura'}).waitFor()}
 await register('recipient');await login('recipient');
 // Native authenticator workflow using Chromium virtual platform device. This is not a fingerprint hardware measurement.
 await page.getByRole('button',{name:'Device security'}).click();await page.locator('select').selectOption('TEST');await page.getByRole('button',{name:'Enroll secure device'}).click();await page.getByText('Secure device enrolled successfully.').waitFor();console.log('RECIPIENT TEST DEVICE ENROLLED');
 await logout();await register('sender');await login('sender');
 await page.getByRole('button',{name:'Device security'}).click();await page.locator('select').selectOption('TEST');await page.getByRole('button',{name:'Enroll secure device'}).click();await page.getByText('Secure device enrolled successfully.').waitFor();console.log('TEST DEVICE ENROLLED');
 await page.getByRole('button',{name:'Upload & encrypt'}).click();
 await page.locator('input[type=file]').setInputFiles({name:'demo-report.txt',mimeType:'text/plain',buffer:Buffer.from('CipherAura browser workflow test.')});
 await page.getByRole('checkbox').check();await page.getByRole('button',{name:'Encrypt & share (1)'}).click();await page.getByText('File encrypted and shared.').waitFor();await page.getByText('demo-report.txt',{exact:true}).waitFor();
 await page.getByRole('button',{name:'Overview',exact:true}).click();
 await logout();await login('recipient');await page.getByRole('button',{name:'Shared with me'}).click();
 await page.getByRole('button',{name:'Download demo-report.txt'}).click();
 let dp=page.waitForEvent('download',{timeout:25000});await page.getByRole('button',{name:'Verify & decrypt'}).click();
 let dl=await dp;const p=await dl.path();if(fs.readFileSync(p,'utf8')!=='CipherAura browser workflow test.')throw Error('Decrypted content differs');await page.getByText('File decrypted locally and downloaded.').waitFor();console.log('RECIPIENT TEST MODE LOCAL DOWNLOAD VERIFIED');
 await logout();await login('sender');await page.getByRole('button',{name:'My files',exact:true}).click();await page.getByRole('button',{name:'Manage demo-report.txt'}).click();await page.getByRole('button',{name:'Revoke',exact:true}).click();await page.getByText('Access revoked. New version and key envelopes created.').waitFor();
 await page.getByText('v2',{exact:true}).waitFor();console.log('REVOCATION V2 VERIFIED');
 await page.getByRole('button',{name:'Download demo-report.txt'}).click();
 dp=page.waitForEvent('download',{timeout:25000});await page.getByRole('button',{name:'Verify & decrypt'}).click();dl=await dp;if(fs.readFileSync(await dl.path(),'utf8')!=='CipherAura browser workflow test.')throw Error('Rotated file differs');await page.getByText('File decrypted locally and downloaded.').waitFor();console.log('TEST MODE LOCAL DOWNLOAD VERIFIED');
 await page.setViewportSize({width:390,height:844});await page.getByRole('button',{name:'Open menu'}).click();await page.getByRole('button',{name:'Overview',exact:true}).click();await page.waitForTimeout(300);
 if(errors.length)throw Error('Browser errors: '+errors.join('; '));console.log('BROWSER WORKFLOW PASS');
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
