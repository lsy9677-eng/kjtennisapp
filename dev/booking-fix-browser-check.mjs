// Local source review at an intercepted origin. No request is sent to the live app or Firebase.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright';
const root=fileURLToPath(new URL('../',import.meta.url));
const output=path.join(root,'dev/artifacts/design-preview');await fs.mkdir(output,{recursive:true});
const browser=await chromium.launch({channel:'chrome',headless:true});
const results=[],blocked=[],errors=[];
try {
const context=await browser.newContext({serviceWorkers:'block'});
await context.route('**/*',async route=>{
 const req=route.request(),u=new URL(req.url());
 if(req.method()!=='GET'){blocked.push(u.origin);return route.abort();}
 if(u.hostname==='tenniskj-app.pages.dev'){
 const name=u.pathname==='/'?'index.html':u.pathname.slice(1);
 if(!/^(assets\/(neungdong|dongbu|oldtown)-map\.svg|index\.html|js\/[a-z-]+\.js|css\/app\.bundle\.css|manifest\.json|abc-(192|512)\.png|court_map\.jpg)$/.test(name))return route.fulfill({status:404,body:''});
 const contentType=name.endsWith('.svg')?'image/svg+xml':name.endsWith('.js')?'application/javascript':name.endsWith('.css')?'text/css':name.endsWith('.html')?'text/html':name.endsWith('.json')?'application/json':name.endsWith('.png')?'image/png':'image/jpeg';
 return route.fulfill({body:await fs.readFile(path.join(root,name)),contentType});
 }
 const sdk=u.pathname.match(/firebase-(app|auth|firestore|storage)-compat\.js$/);
 if(sdk)return route.fulfill({body:await fs.readFile(path.join(root,'node_modules/firebase/firebase-'+sdk[1]+'-compat.js')),contentType:'application/javascript'});
 if(u.hostname==='cdn.jsdelivr.net'&&u.pathname.endsWith('/chart.js'))return route.fulfill({body:await fs.readFile(path.join(root,'node_modules/chart.js/dist/chart.umd.js')),contentType:'application/javascript'});
 if(/\.js$/.test(u.pathname)||u.hostname.includes('recaptcha'))return route.fulfill({body:'',contentType:'application/javascript'});
 blocked.push(u.origin);return route.abort();
});
const page=await context.newPage();page.on('dialog',d=>{console.log('DIALOG',d.message());return d.dismiss();});page.on('pageerror',e=>errors.push(e.message));
await page.goto('https://tenniskj-app.pages.dev/',{waitUntil:'domcontentloaded'});
await page.waitForFunction(()=>typeof updateAdminUI==='function'&&typeof changeCenter==='function');


await page.setViewportSize({width:360,height:780});
await page.evaluate(async()=>{
  // Fully intercepted origin. No real captcha, booking, SMS or payment.
  Object.defineProperty(auth,'currentUser',{value:{uid:'synthetic-member'},configurable:true});
  currentUser={uid:'synthetic-member',name:'가상 회원',phone:'01000000000',isAdmin:false,isCitizen:true};isAdmin=false;
  auth.onAuthStateChanged=()=>()=>{};
  centerVisibility=normalizeCenterVisibility({});centerPublicationApprovals={};
  currentCenter='국제';document.getElementById('hiddenDate').value='2099-12-25';
  selected=[{c:1,t:10},{c:1,t:11}];
  prices=[[5000,5000],[10000,10000],[5000,5000],[10000,10000]];
  window.seasonalPricings=[];window.nightStartHour=19;bankName='테스트은행';bankAccount='12345678';window.venuePolicies={};window.venueBankAccounts={};window.venueContactPhones={};useCardPay=false;
  loadConfig=async()=>({exists:true,data:()=>({prices:prices.flat()})});
  loadSeasonalPricings=async()=>[];loadTransferExpiryTerms=async()=>{await loadCourtGridOnce();return null;};
  isAutomationPolicyEnabled=()=>false;
  window.fixtureSaved=[];saveBook=async(...args)=>window.fixtureSaved.push({args,slots:selected.map(s=>[s.c,s.t]),amount:document.getElementById('txtPrice').innerText});
  // Stub the verification only for the isolated fixture, not for the live service.
  window.fetch=async(url)=>{if(url==='/verify-recaptcha')return {json:async()=>({success:true})};throw Error('external fixture request blocked');};
  window.confirm=()=>true;window.alert=msg=>{window.fixtureAlert=msg;};
  await openBook();
  onRecaptchaSuccess('synthetic-only');
});
await page.locator('#modalBook').waitFor({state:'visible'});
assert.equal(await page.locator('#txtPrice').innerText(),'10,000');
assert.equal(await page.locator('#btnDoPay').isEnabled(),true);
await page.locator('#btnDoPay').click();
await page.waitForFunction(()=>window.fixtureSaved.length===1);
const member=await page.evaluate(()=>({saved:window.fixtureSaved[0],deferred:bookingGridRefreshDeferred,alert:window.fixtureAlert||null}));
assert.equal(member.saved.amount,'10,000');assert.deepEqual(member.saved.slots,[[1,10],[1,11]]);assert.equal(member.alert,null);assert.equal(member.deferred,true);
await page.screenshot({path:path.join(output,'booking-fix-mobile.png'),fullPage:true});
await page.evaluate(()=>{
  closeModal('modalBook'); bookingGridRefreshDeferred=false;
  currentUser={uid:'manager',isAdmin:true,managedCenters:['국제','동부']};isAdmin=true;
  Object.defineProperty(auth,'currentUser',{value:{uid:'manager'},configurable:true});
  renderVenueAdminTools(true);
});
assert.deepEqual(await page.locator('#bulkVenue option').evaluateAll(a=>a.map(e=>e.value)),['국제','동부']);
assert.deepEqual(await page.locator('#rangeDeleteVenue option').evaluateAll(a=>a.map(e=>e.value)),['국제','동부']);
assert.equal(await page.evaluate(()=>{try{assertVenueOperationActor('manager','동부');return true;}catch(_){return false;}}),true);
assert.equal(await page.evaluate(()=>{try{assertVenueOperationActor('manager','능동');return true;}catch(_){return false;}}),false);
console.log(JSON.stringify({result:'PASS',mobileWidth:360,memberSavedMock:member.saved,adminScope:'assigned venues only',blockedRequests:blocked.length,pageErrors:errors},null,2));
}finally{await browser.close();}
