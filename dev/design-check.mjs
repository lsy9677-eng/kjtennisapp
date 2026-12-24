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
await page.evaluate(()=>{
 // Use in-memory data only. Existing production request transports are blocked above.
 loadDB=async()=>{drawGrid();};loadAllRes=()=>{};loadSeasonalPricings=async()=>[];
 currentUser=null;isAdmin=false;isCenterOpen=false;centerVisibility=null;
 const date=new Date();date.setDate(date.getDate()+1);document.getElementById('hiddenDate').value=formatDateStrLocal(date);
 updateAdminUI();drawCalendar();drawGrid();updateBookingContext();
 const demo=(c,t,cls,text)=>{const el=document.getElementById('c-'+c+'-'+t);if(el){el.classList.add(cls);el.innerHTML='<div class="orb '+cls+'-orb">'+text+'</div>';}};
 demo(1,10,'booked','예약');demo(2,11,'pending','대기');demo(3,12,'fixed','정기');
 document.getElementById('gridArea').scrollLeft=0;
});
assert.deepEqual(await page.locator('#centerSel option').evaluateAll(es=>es.map(e=>e.value)),['국제']);
for(const [name,width,height] of [['mobile',390,844],['small-mobile',360,780],['tablet',820,1180],['desktop',1440,1000]]){
 await page.setViewportSize({width,height});
 await page.evaluate(()=>{
  const demo=(c,t,cls,text)=>{const el=document.getElementById('c-'+c+'-'+t);if(el){el.classList.add(cls);el.innerHTML='<div class="orb '+cls+'-orb">'+text+'</div>';}};
  demo(1,10,'booked','예약');demo(2,11,'pending','대기');demo(3,12,'fixed','정기');
  document.getElementById('gridArea').scrollLeft=0;
 });await page.screenshot({path:path.join(output,name+'.png'),fullPage:true});
 const state=await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth,courts:document.querySelectorAll('.head-court').length}));assert.equal(state.scroll,state.width);results.push({name,...state});
}
await page.setViewportSize({width:390,height:844});
assert.equal(await page.locator('#calendarWrap').isVisible(),true);
await page.click('#btnCalendarFold');assert.equal(await page.locator('#calendarWrap').evaluate(e=>e.classList.contains('folded')),true);
await page.click('#btnCalendarFold');assert.equal(await page.locator('#calendarWrap').evaluate(e=>e.classList.contains('folded')),false);
await page.evaluate(()=>{currentUser={isAdmin:true,managedCenters:['국제','능동','동부','원도심']};isAdmin=true;hasDeveloperAccess=()=>true;isDeveloperAccount=()=>true;updateAdminUI();});
assert.equal(await page.locator('#centerSel option').count(),4);
assert.equal(await page.locator('#venueButtons button').count(),4);
await page.evaluate(async()=>{const old=getAdminPhoneNumber; getAdminPhoneNumber=async()=> '01011110001';try{await openVenueAdminSms('동부','모의 취소 안내');}finally{getAdminPhoneNumber=old;}});
assert.equal(await page.locator('#venueAdminSmsPreview').isVisible(),true);
assert.match(await page.locator('#venueAdminSmsPreview a').getAttribute('href'),/^sms:01011110001/);
assert.match(await page.locator('#venueAdminSmsPreview').textContent(),/동부\s*테니스장/);
await page.locator('#venueAdminSmsPreview button').click();
await page.locator('#venueAdminSmsPreview').waitFor({state:'detached'});
await page.evaluate(()=>{renderVenuePolicySettings();openModal('modalSet');});
assert.equal(await page.locator('#venueContactPanel').isVisible(),true);
assert.equal(await page.locator('#vcpCenter option').count(),4);
await page.selectOption('#vcpCenter','동부');
await page.selectOption('#vcpMode','custom');
await page.fill('#vcpPhone','not-a-phone');
await page.click('#vcpSave');
assert.match(await page.locator('#vbaStatus, #vcpStatus').allTextContents().then(a=>a.join(' ')),/올바른 휴대전화/);
await page.evaluate(()=>closeModal('modalSet'));

assert.equal(await page.locator('#centerSel').isVisible(),false);
assert.equal(await page.locator('header #centerSel').count(),0);
for(const width of [320,360,390,820,1440]){
 await page.setViewportSize({width,height:780});
 const layout=await page.evaluate(()=>({navHeight:document.getElementById('venueChooser').getBoundingClientRect().height,navWidth:document.documentElement.scrollWidth,rows:[...document.querySelectorAll('#venueButtons button,#btnFavoriteVenue')].map(e=>Math.round(e.getBoundingClientRect().top)),fits:[...document.querySelectorAll('#venueButtons button,#btnFavoriteVenue')].every(e=>e.scrollWidth<=e.clientWidth+1)}));
 assert.ok(layout.navHeight<=46,JSON.stringify(layout));assert.equal(layout.navWidth,width);assert.ok(Math.max(...layout.rows)-Math.min(...layout.rows)<=2);assert.ok(layout.fits,JSON.stringify(layout));
}
await page.setViewportSize({width:360,height:780});
await page.screenshot({path:path.join(output,'compact-venue-admin.png')});
await page.setViewportSize({width:390,height:844});

await page.locator('#venueButtons [data-venue="능동"]').click();
assert.equal(await page.locator('#venueButtons [data-venue="능동"]').getAttribute('aria-pressed'),'true');
await page.click('#btnFavoriteVenue');
assert.match(await page.locator('#venueFavoriteStatus').textContent(),/능동/);
await page.locator('#venueButtons [data-venue="동부"]').click();
assert.equal(await page.evaluate(()=>currentCenter),'동부');
await page.evaluate(()=>{venuePreferenceApplied=false;updateAdminUI();});
assert.equal(await page.evaluate(()=>currentCenter),'능동');
await page.setViewportSize({width:360,height:780});
assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),360);
await page.screenshot({path:path.join(output,'favorite-venues.png')});
await page.click('#btnFavoriteVenue'); // clear this test preference
await page.setViewportSize({width:390,height:844});
await page.evaluate(()=>{window.venueBankAccounts={국제:{bankName:'테스트 은행',bankAccount:'111-111-111'},능동:{bankName:'테스트 은행',bankAccount:'222-222-222'},동부:{bankName:'테스트 은행',bankAccount:'333-333-333'},원도심:{bankName:'테스트 은행',bankAccount:'444-444-444'}};});
for(const [id,account] of [['국제','111-111-111'],['능동','222-222-222'],['동부','333-333-333'],['원도심','444-444-444']]){
 await page.locator('#venueButtons [data-venue="'+id+'"]').click();
 assert.equal(await page.locator('#dispAcc').textContent(),account);
}

for(const [id,count] of [['능동',8],['원도심',4],['동부',7]]){
 await page.evaluate(()=>{selected=[{c:8,t:10}];document.getElementById('btnMainBook').disabled=false;});
 const previousDate=await page.locator('#hiddenDate').inputValue();
 await page.locator('#venueButtons [data-venue="'+id+'"]').click();
 assert.equal(await page.locator('.head-court').count(),count);
 assert.equal(await page.locator('.chk-bulk-court').count(),count);
 assert.equal(await page.locator('#hiddenDate').inputValue(),previousDate);
 assert.equal(await page.evaluate(()=>selected.length),0);
 assert.equal(await page.locator('#btnMainBook').isDisabled(),true);
 assert.equal(await page.locator('#bookingAdminPreview').evaluate(el=>el.hidden),false);
 assert.match(await page.locator('#centerSel option:checked').textContent(),/비공개/);
 await page.evaluate(()=>showMap(1));await page.waitForFunction(()=>document.getElementById('mapImg').complete&&document.getElementById('mapImg').naturalWidth>0);assert.equal(await page.locator('#mapEmpty').isVisible(),false);assert.equal(await page.locator('#highlightBox').isVisible(),true);assert.equal(await page.locator('#highlightBox').getAttribute('aria-label'),'1코트 위치');if(id==='동부'||id==='원도심'){await page.waitForTimeout(400);await page.screenshot({path:path.join(output,'map-'+id+'.png')});}await page.evaluate(()=>closeModal('modalMap'));
 results.push({venue:id,courts:count,selectionReset:true,datePreserved:true});
}
// Verified numbered facility maps: preserve all actual court IDs; no live reservation or member data.
for(const [width,height] of [[360,780],[820,900]]){
 await page.setViewportSize({width,height});
 await page.evaluate(()=>showMap(4,'국제'));
 await page.waitForFunction(()=>document.getElementById('mapImg').complete&&document.getElementById('mapImg').naturalWidth>0);
 const markers=page.locator('#modalMap .map-court-number');
 assert.deepEqual(await markers.allTextContents(),['1','2','3','4','5','6','7','8']);
 const selected=await page.evaluate(()=>{const b=document.getElementById('highlightBox').getBoundingClientRect(),m=document.querySelector('.map-court-number[data-court="4"]').getBoundingClientRect();return Math.abs((b.left+b.width/2)-(m.left+m.width/2))<1&&Math.abs((b.top+b.height/2)-(m.top+m.height/2))<1;});
 assert.equal(selected,true);
 assert.equal(await page.locator('#highlightBox').textContent(),'');
 await page.waitForTimeout(400);
 await page.screenshot({path:path.join(output,'map-international-'+width+'.png')});
 await page.evaluate(()=>showMap(4,'능동'));
 await page.waitForFunction(()=>document.getElementById('mapImg').complete&&document.getElementById('mapImg').naturalWidth>0);
 assert.equal(await page.locator('#modalMap .map-court-number-layer').isVisible(),false);
 assert.equal(await page.locator('#highlightBox').textContent(),'');
 assert.match(await page.locator('#mapImg').getAttribute('src'),/neungdong-map\.svg\?v=court-numbers/);
 await page.waitForTimeout(400);
 await page.screenshot({path:path.join(output,'map-neungdong-'+width+'.png')});
 await page.evaluate(()=>closeModal('modalMap'));
}
await page.setViewportSize({width:360,height:780});
await page.evaluate(()=>{centerVisibility=normalizeCenterVisibility({'능동':true});centerPublicationApprovals={'능동':true};currentUser=null;isAdmin=false;updateAdminUI();});
assert.deepEqual(await page.locator('#centerSel option').evaluateAll(es=>es.map(e=>e.value)),['국제','능동']);
assert.equal(await page.evaluate(()=>currentCenter),'국제');
await page.locator('#venueButtons [data-venue="능동"]').click();assert.equal(await page.locator('.head-court').count(),8);
await page.evaluate(()=>{centerVisibility=normalizeCenterVisibility({});updateAdminUI();});
assert.equal(await page.evaluate(()=>currentCenter),'국제');assert.equal(await page.locator('#centerSel option').count(),1);
// Scope selectors in the settings modal are independent, with no live data changes.
await page.evaluate(()=>{currentUser={isAdmin:true,managedCenters:['동부','원도심']};isDeveloperAccount=()=>false;hasDeveloperAccess=()=>false;updateAdminUI();renderVenueAdminTools(true);openModal('modalSet');});
assert.equal(await page.locator('#venueButtons button').count(),4);
await page.evaluate(()=>closeModal('modalSet'));
await page.locator('#venueButtons [data-venue="능동"]').click();
assert.equal(await page.locator('#venuePreviewReadOnlyHint').isVisible(),true);
assert.equal(await page.locator('#btnMainBook').isDisabled(),true);
assert.equal(await page.locator('#inlineBatchControls').isVisible(),false);
await page.evaluate(()=>paint({center:'능동',court:1,time:10,date:'2030-01-01',status:'BOOKED',name:'합성 개인 이름',phone:'01011111111',uid:'synthetic'},'test','reservations'));
assert.equal(await page.locator('#c-1-10').textContent(),'예약');
assert.equal(await page.locator('#c-1-10').getAttribute('data-ph'),null);
await page.locator('#c-1-10').click();
assert.equal(await page.locator('#btnMainBook').isDisabled(),true);
await page.locator('#venueButtons [data-venue="동부"]').click();
assert.equal(await page.locator('#venuePreviewReadOnlyHint').isVisible(),false);
await page.evaluate(()=>{renderVenueAdminTools(true);openModal('modalSet')});
assert.deepEqual(await page.locator('#bulkVenue option').evaluateAll(es=>es.map(e=>e.value)),['동부','원도심']);
assert.deepEqual(await page.locator('#rangeDeleteVenue option').evaluateAll(es=>es.map(e=>e.value)),['동부','원도심']);
await page.selectOption('#bulkVenue','동부');assert.equal(await page.locator('#bulkCourts .chk-bulk-court').count(),7);
await page.locator('#bulkCourts input[value="7"]').check();
await page.selectOption('#bulkVenue','원도심');assert.equal(await page.locator('#bulkCourts .chk-bulk-court').count(),4);assert.equal(await page.locator('#bulkCourts .chk-bulk-court:checked').count(),0);
await page.selectOption('#rangeDeleteVenue','동부');assert.equal(await page.locator('#bulkVenue').inputValue(),'원도심');assert.equal(await page.locator('#rangeDeleteVenue').inputValue(),'동부');
assert.equal(await page.locator('#btnGlobalBackup').isVisible(),false);assert.equal(await page.locator('#btnGlobalRestore').isVisible(),false);
await page.screenshot({path:path.join(output,'scoped-venue-tools.png'),fullPage:true});
await page.evaluate(()=>{closeModal('modalSet');currentUser={isAdmin:true};isDeveloperAccount=()=>true;hasDeveloperAccess=()=>false;updateAdminUI();});
assert.equal(await page.locator('#venueButtons button').count(),4);
await page.locator('#venueButtons [data-venue="원도심"]').click();
assert.equal(await page.locator('#venuePreviewReadOnlyHint').isVisible(),false);
await page.evaluate(()=>{closeModal('modalSet');currentUser={isAdmin:true,managedCenters:['국제','능동','동부','원도심']};isDeveloperAccount=()=>true;hasDeveloperAccess=()=>true;updateAdminUI()});
// Save only one chosen venue to an in-memory settings document; no Firebase write.
const saved=await page.evaluate(async()=>{
 currentUser={isAdmin:true,managedCenters:["국제","능동","동부","원도심"]};isAdmin=true;renderCenterVisibilitySettings();
 document.querySelector('[data-center-visibility="동부"]').checked=true;syncCenterVisibilityMaster();
 const captured=[];db.collection=()=>({doc:()=>({set:async data=>captured.push(data)})});
 loadConfig=async()=>{};window.confirm=()=>true;window.prompt=()=> '동부 공개';await saveSet();return captured[0];
});
assert.deepEqual(saved.centerVisibility,{'국제':true,'능동':false,'동부':true,'원도심':false});assert.deepEqual(saved.centerPublicationApprovals,saved.centerVisibility);assert.equal(saved.isCenterOpen,false);
await page.evaluate(()=>{renderCenterVisibilitySettings();openModal('modalSet');});
await page.waitForTimeout(350);
await page.screenshot({path:path.join(output,'venue-settings.png'),fullPage:true});
assert.deepEqual(errors.filter(message=>message!=='Failed to fetch'),[]);
console.log(JSON.stringify({results,savedVisibility:saved.centerVisibility,blockedRequests:blocked.length,pageErrors:errors},null,2));
await fs.writeFile(path.join(output,'verification.json'),JSON.stringify({results,savedVisibility:saved.centerVisibility,blockedRequests:blocked.length,pageErrors:errors},null,2));
}finally{await browser.close()}
