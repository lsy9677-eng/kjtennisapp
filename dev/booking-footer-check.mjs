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
const context=await browser.newContext({serviceWorkers:'block',viewport:{width:412,height:832}});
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



await page.evaluate(()=>{
 Object.defineProperty(auth,'currentUser',{value:{uid:'fixture-manager'},configurable:true});
 currentUser={uid:'fixture-manager',name:'가상 관리자',phone:'000',isAdmin:true,managedCenters:['국제','능동','동부','원도심']};isAdmin=true;
 auth.onAuthStateChanged=()=>()=>{};loadDB=async()=>{};scheduleLoadDB=()=>{};loadCourtGridOnce=async()=>{};currentCenter='국제';document.getElementById('btnLogin').style.display='none';document.getElementById('btnOut').style.display='inline-block';document.getElementById('btnSet').style.display='inline-block';
 updateAdminUI(); drawGrid(); document.getElementById('weatherBanner').style.display='flex';
 window.fixtureBookingClicks=0;openBook=()=>window.fixtureBookingClicks++;
});
for(const [width,height] of [[320,568],[360,640],[360,740],[390,780],[412,832],[820,850]]) {
 await page.setViewportSize({width,height});
 for(const folded of [false,true]) for(const count of [0,2,6]) for(const weather of [false,true]) {
  await page.evaluate(({folded,count,weather})=>{
   document.getElementById('calendarWrap').classList.toggle('folded',folded);
   document.getElementById('weatherBanner').style.display=weather?'flex':'none';
   selected=Array.from({length:count},(_,i)=>({c:i<3?7:8,t:18+i%3}));bookingSelectionDate='2099-12-25';updateSelectionSummary();
   document.getElementById('btnMainBook').disabled=!count;
  },{folded,count,weather});
  const bounds=await page.evaluate(()=>{const btn=document.getElementById('btnMainBook'),bar=document.getElementById('mobileBookingBar'),nav=document.getElementById('mobileBottomNav'),grid=document.getElementById('gridArea');const b=btn.getBoundingClientRect(),f=bar.getBoundingClientRect(),n=nav.getBoundingClientRect(),g=grid.getBoundingClientRect();const row=document.getElementById('row-head-8'),r=row.getBoundingClientRect();return {rowBottom:r.bottom,rowTop:r.top,gridScrollHeight:grid.scrollHeight,gridClientHeight:grid.clientHeight,buttonTop:b.top,buttonBottom:b.bottom,navTop:n.top,footerBottom:f.bottom,footerTop:f.top,gridTop:g.top,gridBottom:g.bottom,buttonHit:btn.contains(document.elementFromPoint(b.x+b.width/2,b.y+b.height/2)),viewWidth:document.documentElement.scrollWidth};});
  assert.ok(bounds.gridBottom<=bounds.footerTop+1,JSON.stringify({width,height,folded,count,weather,bounds}));
  assert.ok(bounds.gridBottom>bounds.gridTop,JSON.stringify(bounds));
  if(bounds.gridScrollHeight<=bounds.gridClientHeight+2)assert.ok(bounds.rowBottom<=bounds.footerTop+1,JSON.stringify(bounds));
  if(height>=740)assert.ok(bounds.rowBottom<=bounds.gridBottom+1,JSON.stringify({width,height,folded,count,weather,bounds}));
  assert.ok(bounds.buttonBottom<=bounds.navTop-1,JSON.stringify({width,height,folded,count,bounds}));
  assert.ok(bounds.buttonTop>=0&&bounds.footerBottom<=bounds.navTop,JSON.stringify(bounds));
  assert.ok(bounds.viewWidth<=width,JSON.stringify(bounds));if(bounds.gridScrollHeight>bounds.gridClientHeight+2){
   const reachable=await page.evaluate(()=>{const g=document.getElementById('gridArea'),row=document.getElementById('row-head-8');g.scrollTop=Math.max(0,row.getBoundingClientRect().bottom-g.getBoundingClientRect().bottom+2);const r=row.getBoundingClientRect(),hit=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);const ok=row.contains(hit);g.scrollTop=0;return ok;});assert.ok(reachable,JSON.stringify({width,height,folded,count,weather,bounds}));
  }
  if(count){assert.ok(bounds.buttonHit,JSON.stringify(bounds));await page.locator('#btnMainBook').click({timeout:3000});}
  results.push({width,height,folded,count,buttonAboveNav:true});
 }
}
for(const [width,height] of [[740,360],[667,375]]){
 await page.setViewportSize({width,height});
 await page.evaluate(()=>{document.getElementById('calendarWrap').classList.remove('folded');document.getElementById('weatherBanner').style.display='flex';selected=[{c:8,t:18},{c:8,t:19}];bookingSelectionDate='2099-12-25';updateSelectionSummary();document.getElementById('btnMainBook').disabled=false;});
 await page.locator('#btnMainBook').scrollIntoViewIfNeeded();
 const reachable=await page.evaluate(()=>{const b=document.getElementById('btnMainBook'),r=b.getBoundingClientRect(),n=document.getElementById('mobileBottomNav').getBoundingClientRect();return r.bottom<=n.top&&b.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));});
 assert.ok(reachable,'landscape footer inaccessible');await page.locator('#btnMainBook').click({timeout:3000});
 results.push({width,height,landscape:true});
}
await page.setViewportSize({width:412,height:832});
await page.evaluate(()=>{document.getElementById('calendarWrap').classList.remove('folded');selected=[{c:7,t:18},{c:7,t:19}];bookingSelectionDate='2099-12-25';updateSelectionSummary();document.getElementById('btnMainBook').disabled=false;});
await page.screenshot({path:path.join(output,'booking-footer-mobile.png'),fullPage:true});
console.log(JSON.stringify({result:'PASS',cases:results.length,clicks:await page.evaluate(()=>window.fixtureBookingClicks),blocked:blocked.length,pageErrors:errors}));
}finally{await browser.close();}
