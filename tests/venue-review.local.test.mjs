import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../js/booking-core.js',import.meta.url),'utf8');
const limited=()=>Object.assign(new Error('Server responded with status 429'),{code:'unknown'});
function fixture({failBefore=0,loseCommit=false,monitorFailure=false,existing}={}) {
    const rows=new Map(existing||[]),writes=[],logs=[],alerts=[],waits=[],refreshes=[];
    let attempts=0;
    const nodes=Object.fromEntries(['hiddenDate','txtPrice','bkName','bkPhone','btnDoPay'].map(id=>[id,{value:'2030-11-04',innerText:'1000',style:{}}]));
    const c={Date,Math,Map,Number,String,Array,console:{warn(){},error(){}},
        getVenuePolicy:()=>({bankName:'테스트은행',bankAccount:'111-111-111'}),isAdmin:false,currentCenter:'국제',currentUser:{name:'가상회원',phone:'000',uid:'synthetic-user'},auth:{currentUser:{uid:'synthetic-user'}},selected:[{c:2,t:10},{c:2,t:11}],
        document:{getElementById:id=>nodes[id]||null},navigator:{userAgent:'synthetic'},
        firebase:{firestore:{FieldValue:{serverTimestamp:()=>0}}},
        setTimeout(fn,ms){waits.push(ms);if(ms>=1000)queueMicrotask(fn);return 1;},
        alert:message=>alerts.push(message),confirm:()=>false,formatCourtTimeSummary:()=>'',createBookingRequestId:()=> 'request-one',getMacroClientId:()=> 'synthetic-client',
        buildSlotLockId:(...parts)=>parts.join('_'),logBookingAttempt:async meta=>logs.push(meta),checkBookingGuards:async()=>{},validateDailyReservationLimits:async()=>{},
        hasRecurringConflict:async()=>false,addRecurringOccupiedSlotsToMap:async()=>{},validateRequestedSlotPattern:()=>{},maybeAutoBlockUser:async()=>{if(monitorFailure)throw limited();},
        showSuccessAnimation(){},closeModal(){},_invalidateReservationsCache(){},_invalidateMyReservedDatesCache(){},scheduleLoadDB(){},refreshAfterCourtMutation(center,date){refreshes.push([center,date]);},drawCalendar(){},refreshTodayMyReservationCard(){},sendSmsToAdmin(){},
        db:{collection:()=>({doc:id=>({id}),where(){return this;},get:async()=>({forEach(){}})}),runTransaction:async operation=>{
            attempts++;if(attempts<=failBefore)throw limited();
            const pending=[];
            await operation({get:async ref=>({exists:rows.has(ref.id),data:()=>rows.get(ref.id)}),set:(ref,data)=>pending.push([ref.id,data])});
            for(const [id,data] of pending){rows.set(id,data);writes.push(id);}
            if(loseCommit&&pending.length) {loseCommit=false;throw limited();}
        }} };
    c.window=c;vm.createContext(c);vm.runInContext(source,c);
    c.isBookingPriceReady=()=>true;c.updateBookingSubmitAvailability=()=>{nodes.btnDoPay.disabled=c.bookingSaveInProgress||c.bookingPaymentInProgress;};
    return {c,rows,writes,logs,alerts,waits,refreshes,nodes,attempts:()=>attempts};
}
test('member HTTP 429 before save retries with backoff and saves both pending slots once',async()=>{
    const f=fixture({failBefore:2});await f.c.saveBook('TRANSFER');
    assert.equal(f.attempts(),3);assert.equal(f.rows.size,2);assert.equal(f.writes.length,2);
    assert.deepEqual(f.refreshes,[['국제','2030-11-04']]);
    assert.ok(f.waits.includes(1000)||f.waits.some(n=>n>=1000&&n<1300));assert.ok(f.waits.some(n=>n>=2500&&n<2800));
    assert.equal(f.logs.filter(log=>log.result==='TRY').length,1);assert.equal(f.logs.filter(log=>log.result==='SUCCESS').length,1);
    for(const row of f.rows.values()){assert.equal(row.status,'PENDING');assert.equal(row.paymentUid,'TRANSFER');}
    assert.equal(f.nodes.btnDoPay.disabled,false);
});
test('lost commit response: retry recognizes only the same request without duplicate writes',async()=>{
    const f=fixture({loseCommit:true});await f.c.saveBook('TRANSFER');assert.equal(f.attempts(),2);assert.equal(f.writes.length,2);assert.equal(f.rows.size,2);assert.deepEqual(f.alerts,[]);
});
test('occupied slot belonging to another request is never overwritten after retry',async()=>{
    const id='국제_2030-11-04_2_10',other={status:'BOOKED',requestId:'other',uid:'another-user'};
    const f=fixture({failBefore:1,existing:[[id,other]]});await f.c.saveBook('TRANSFER');
    assert.equal(f.attempts(),2);assert.equal(f.writes.length,0);assert.equal(f.rows.get(id),other);assert.match(f.alerts[0],/선점/);
});
test('persistent 429 stops after three attempts, restores button and gives an actionable message',async()=>{
    const f=fixture({failBefore:9});await f.c.saveBook('TRANSFER');assert.equal(f.attempts(),3);assert.equal(f.writes.length,0);assert.equal(f.refreshes.length,0);assert.match(f.alerts[0],/내 예약/);assert.doesNotMatch(f.alerts[0],/Server responded/);assert.equal(f.nodes.btnDoPay.disabled,false);
});
test('post-commit monitoring 429 cannot turn a saved member reservation into failure',async()=>{
    const f=fixture({monitorFailure:true});await f.c.saveBook('TRANSFER');assert.equal(f.rows.size,2);assert.equal(f.logs.filter(log=>log.result==='FAIL').length,0);assert.deepEqual(f.alerts,[]);
});
test('concurrent save submits only one request and captures its original center',async()=>{
    const f=fixture({failBefore:1});const first=f.c.saveBook('TRANSFER');f.c.currentCenter='다른 구장';await f.c.saveBook('TRANSFER');await first;
    assert.equal(f.logs.filter(log=>log.result==='TRY').length,1);assert.equal(f.writes.length,2);assert.ok([...f.rows.keys()].every(id=>id.startsWith('국제_')));
});
test('permission/validation errors and explicit daily quota failures are not automatically retried',async()=>{
    for(const error of [Object.assign(new Error('denied'),{code:'permission-denied'}),new Error('선점'),Object.assign(new Error('Daily quota exceeded'),{code:'resource-exhausted'})]){
        const f=fixture();let calls=0;f.c.db.runTransaction=async()=>{calls++;throw error;};await f.c.saveBook('TRANSFER');assert.equal(calls,1);assert.equal(f.writes.length,0);
    }
});
test('administrator saves retain BOOKED status',async()=>{
    const f=fixture();f.c.isAdmin=true;f.c.adminDefaultName='가상관리자';await f.c.saveBook('ADMIN');assert.equal(f.rows.size,2);for(const row of f.rows.values())assert.equal(row.status,'BOOKED');
});

import {pendingGroup} from '../push-server/core.mjs';
import {assessGroup} from '../expiry-server/core.mjs';
const venues=[['국제',8],['능동',8],['동부',7],['원도심',4]];
test('all four venues save their final court independently in synthetic booking flow, and every venue is staged for deposit/expiry',async()=>{
 for(const [venue,max] of venues){
   const existing=[['국제_2030-11-04_2_10',{status:'BOOKED',requestId:'old',uid:'old'}]];
   const f=fixture({existing});f.c.currentCenter=venue;f.c.selected=[{c:max,t:10},{c:max,t:11}];
   await f.c.saveBook('TRANSFER',{sinceMs:123456789,minutes:120},false);
   assert.equal(f.writes.length,2,venue);
   for(const id of f.writes){const d=f.rows.get(id);assert.equal(d.center,venue);assert.equal(d.court,max);assert.equal(d.status,'PENDING');assert.ok(id.startsWith(venue+'_'));assert.equal(Object.hasOwn(d,'transferQuoteWon'),true);assert.equal(Object.hasOwn(d,'expiryMinutes'),true);}
   assert.deepEqual(f.refreshes,[[venue,'2030-11-04']]);
   assert.equal(f.rows.get(existing[0][0]).requestId,'old');
   const a=fixture();a.c.currentCenter=venue;a.c.selected=[{c:max,t:12}];a.c.isAdmin=true;a.c.adminDefaultName='TestAdmin';await a.c.saveBook('ADMIN');assert.equal(a.rows.size,1);assert.equal([...a.rows.values()][0].status,'BOOKED');
   console.log('VENUE',venue,'member PENDING + admin BOOKED; deposit/expiry enrollment',true);
 }
});
test('notification planner and expiry processor accept all known venues even with identical synthetic booking',()=>{
 const now=Date.parse('2026-12-23T10:40:00Z'),makeTime=n=>({toMillis:()=>n}),recent=now-60_000,old=now-7200000;
 for(const [venue,max] of venues){
  const common={center:venue,court:max,time:10,date:'2030-11-04',requestSlotCount:1,requestId:'req_test',uid:'test-member',actorRole:'USER',status:'PENDING',paymentUid:'TRANSFER',source:'WEB_APP_V10',name:'Test',expiryConsentRequestId:'req_test',expiryPolicySinceMs:now-10800000,expiryMinutes:60};
  const id=[venue,common.date,max,10].join('_');
  const staged={...common,at:makeTime(recent),requestStartedAtMs:recent};
  assert.equal(Boolean(pendingGroup([{id,d:staged}],staged,now)),true);
  const prior={...common,at:makeTime(old),requestStartedAtMs:old};
  const policy={enabled:true,mode:'unapproved',minutes:60,activeSince:makeTime(now-10800000)};
  assert.equal(Boolean(assessGroup([{id,data:prior}],policy,now)),true);
  console.log('BACKEND',venue,'notification/expiry support',true);
 }
});
