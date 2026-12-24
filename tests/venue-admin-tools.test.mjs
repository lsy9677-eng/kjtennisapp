import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const actions=fs.readFileSync(new URL('../js/admin-actions.js',import.meta.url),'utf8');
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const config=fs.readFileSync(new URL('../js/config.js',import.meta.url),'utf8');
const ui=fs.readFileSync(new URL('../js/reservation-ui.js',import.meta.url),'utf8');
const confirmedMaps=ui.slice(ui.indexOf('/* CONFIRMED_VENUE_MAPS_START'),ui.indexOf('/* CONFIRMED_VENUE_MAPS_END'));
const bulk=actions.slice(actions.indexOf('let venueAdminBusy'),actions.indexOf('function reservationApprovalIdentity'));
const range=actions.slice(actions.indexOf('function venueRangeDeleteStamp'),actions.indexOf('async function doBlock(isRecur)'));
const deleteHelper=html.slice(html.indexOf('async function deleteReservationsWithLocksByIds'),html.indexOf('    let isAdmin = false;'));
const key=(center,date,court,time)=>[center,date,court,time].join('_');
function fixture(){
 const date='2099-02-01',next='2099-02-02';
 const records=new Map(),recurring=new Map(),logs=[],notices=[],alerts=[],confirms=[],refreshes=[];
 const inputs={bulkVenue:{value:'동부'},rangeDeleteVenue:{value:'동부'},bulkStart:{value:date},bulkEnd:{value:date},bulkTimeStart:{value:'8'},bulkTimeEnd:{value:'10'},bulkLabel:{value:'테스트 단체'},bulkUnitPrice:{value:'0'},rangeDelStart:{value:date},rangeDelEnd:{value:date},rangeDeleteIncludeSpecial:{checked:false}};
 let courts=[1,7];
 const c={APP_ENV:{isDevelopment:false},isAdmin:true,currentUser:{isAdmin:true,managedCenters:['동부','원도심']},auth:{currentUser:{uid:'manager'}},slotLocksEnabled:false,
 document:{addEventListener:()=>{},getElementById:id=>inputs[id]||null,querySelectorAll:selector=>selector.includes(':checked')?courts.map(value=>({value:String(value)})):[]},
 alert:msg=>alerts.push(msg),confirm:msg=>{confirms.push(msg);return true;},closeModal:()=>{},buildSlotLockId:key,
 getVenuePolicy:venue=>({adminPhone:'manager-'+venue}),refreshAfterCourtMutation:(...args)=>refreshes.push(args),
 recurringRuleMatchesDate:(r,d)=>(!r.startDate||r.startDate<=d)&&(!r.endDate||r.endDate>=d)&&(!r.weekDays||r.weekDays.includes(new Date(d).getUTCDay())),
 reservationApprovalIdentity:d=>JSON.stringify([d.center,d.date,d.court,d.time,d.uid,d.name,d.status]),writeCancellationGroup:async(_,docs)=>notices.push(docs.map(d=>d.id)),
 recoveryBackupReservationsByIds:async(ids,label,operation,extra)=>{logs.push(['backup',...ids,extra.center]);return 'point';},confirmBookingCancellationNotice:async()=>{}};
 c.window=c;vm.createContext(c);vm.runInContext(config,c);vm.runInContext(confirmedMaps,c);vm.runInContext(bulk+range+deleteHelper,c);
 c.setVenueAdminBusy=busy=>{vm.runInContext('venueAdminBusy='+busy,c);};
 const dataFor=(col,id)=>col==='reservations'?records.get(id):col==='recurring'?recurring.get(id):undefined;
 const ref=(col,id)=>({col,id,get:async()=>doc(col,id)});
 const doc=(col,id)=>({id,ref:ref(col,id),exists:dataFor(col,id)!==undefined,data:()=>structuredClone(dataFor(col,id))});
 const query=(col,filters=[])=>({doc:id=>ref(col,id),where:(...args)=>query(col,[...filters,args]),get:async()=>{
  logs.push(['query',col,...filters]);const source=col==='reservations'?records:recurring;
  return {docs:[...source.entries()].filter(([id,d])=>filters.every(([field,op,value])=>op==='=='?d[field]===value:op==='>='?d[field]>=value:d[field]<=value)).map(([id])=>doc(col,id))};
 }});
 c.db={collection:col=>query(col),runTransaction:async work=>{
  const writes=[];const count=await work({get:async r=>doc(r.col,r.id),set:(r,data)=>writes.push(['set',r,data]),delete:r=>writes.push(['delete',r])});
  for(const [op,r,data] of writes){logs.push([op,r.col,r.id]);if(op==='set')records.set(r.id,structuredClone(data));else records.delete(r.id);}return count;
 }};
 const put=(center,court,time,status='BOOKED',uid='member',day=date,id=key(center,day,court,time))=>{records.set(id,{center,date:day,court,time,status,uid,name:'synthetic'});return id;};
 return {c,inputs,records,recurring,logs,alerts,confirms,refreshes,notices,put,date,next,setCourts:v=>courts=v};
}
test('confirmed map labels and positions match official right-to-left numbering',()=>{
 const c=fixture().c;const d=c.CENTERS['동부'].pos,o=c.CENTERS['원도심'].pos;
 for(let n=1;n<=6;n++){assert.equal(d[n][0],42.5);assert.ok(Math.abs(d[n][1]-(705-(n-1)*128)/9)<.0001);}
 assert.equal(d[7][0],16.25);assert.equal(d[7][1],22.2222);
 assert.ok(o[4][0]<o[3][0]&&o[4][1]<o[2][1]);assert.equal(o[4][0],o[2][0]);assert.equal(o[3][0],o[1][0]);assert.equal(o[2][1],o[1][1]);assert.equal(o[3][1],o[4][1]);
 for(const venue of ['동부','원도심']){const p=c.CENTERS[venue];const svg=fs.readFileSync(new URL('../'+p.img.split('?')[0],import.meta.url),'utf8');assert.ok(!svg.includes('확정 후 안내'));for(let n=1;n<=p.courts;n++){assert.match(svg,new RegExp('data-court="'+n+'"'));}}
});
test('bulk rental writes chosen venue only, valid bounds, per-venue phone and zero price',async()=>{
 const f=fixture();const other=f.put('국제',1,8);await f.c.doBulkReserve();
 assert.equal(f.records.size,5);assert.equal(f.records.get(other).center,'국제');
 for(const id of [key('동부',f.date,1,8),key('동부',f.date,1,9),key('동부',f.date,7,8),key('동부',f.date,7,9)]){
  assert.equal(f.records.get(id).center,'동부');assert.equal(f.records.get(id).phone,'manager-동부');assert.equal(f.records.get(id).customPrice,0);
 }
 assert.match(f.confirms[0],/동부 테니스장.*단체 대관/);assert.ok(f.logs.filter(x=>x[0]==='query').every(x=>x.slice(2).some(p=>p[0]==='center'&&p[2]==='동부')));
});
test('bulk denies unmanaged venue and courts outside selected venue',async()=>{
 const f=fixture();f.inputs.bulkVenue.value='국제';await f.c.doBulkReserve();assert.equal(f.logs.length,0);
 f.inputs.bulkVenue.value='원도심';await f.c.doBulkReserve();assert.equal(f.logs.length,0);assert.match(f.alerts.at(-1),/코트/);
});
test('bulk rejects malformed dates, ranges, time and price before queries',()=>{
 const f=fixture(),valid={venue:'동부',start:f.date,end:f.next,courts:[7],timeS:6,timeE:22,label:'가상',customPrice:null};
 for(const change of [{start:'2099-02-31'},{end:'2099-01-01'},{timeS:5},{timeE:23},{timeS:22},{courts:[8]},{customPrice:-1}]){
  assert.throws(()=>f.c.buildVenueBulkTargets({...valid,...change}));
 }
});
test('bulk never overwrites canonical or legacy reservation',async()=>{
 for(const id of [key('동부','2099-02-01',1,8),'legacy']){
  const f=fixture();f.put('동부',1,8,'BOOKED','member',f.date,id);await f.c.doBulkReserve();assert.equal(f.records.size,1);assert.equal(f.records.get(id).uid,'member');assert.match(f.alerts.at(-1),/덮어쓰지 않습니다/);
 }
});
test('bulk detects recurring conflict and leaves existing records intact',async()=>{
 const f=fixture();f.recurring.set('r',{center:'동부',court:7,time:9,status:'FIXED',startDate:f.date,endDate:f.date});await f.c.doBulkReserve();assert.equal(f.records.size,0);assert.match(f.alerts.at(-1),/정기대관/);
});
test('bulk transaction refuses concurrent slot and changed account without overwrite',async()=>{
 const f=fixture();const orig=f.c.db.runTransaction;f.c.db.runTransaction=async fn=>{f.put('동부',1,8);return orig(fn);};await f.c.doBulkReserve();assert.equal(f.records.size,1);assert.equal(f.records.get(key('동부',f.date,1,8)).uid,'member');
 const g=fixture();g.c.confirm=()=>{g.c.auth.currentUser={uid:'other'};return true;};await g.c.doBulkReserve();assert.equal(g.records.size,0);assert.match(g.alerts.at(-1),/권한/);
});
test('range deletion defaults to ordinary bookings exclusively in selected venue and dates',async()=>{
 const f=fixture();const a=f.put('동부',1,8),b=f.put('동부',1,9,'PENDING'),bulk=f.put('동부',7,8,'BOOKED','ADMIN_BULK'),blocked=f.put('동부',7,9,'BLOCKED','ADMIN_BLOCK'),other=f.put('원도심',1,8),future=f.put('동부',1,8,'BOOKED','member',f.next);
 f.recurring.set('fixed',{center:'동부',court:1,time:8});
 await f.c.doRangeDelete();assert.ok(!f.records.has(a)&&!f.records.has(b));for(const id of [bulk,blocked,other,future])assert.ok(f.records.has(id));
 assert.equal(f.recurring.size,1);assert.match(f.confirms[0],/동부 테니스장/);assert.match(f.confirms[0],/일반 예약만 2건/);
 const backup=f.logs.find(x=>x[0]==='backup');assert.deepEqual(backup,['backup',a,b,'동부']);
});
test('explicit opt-in includes group bookings and blocked slots, not other venues',async()=>{
 const f=fixture();const a=f.put('동부',7,8,'BOOKED','ADMIN_BULK'),b=f.put('동부',7,9,'BLOCKED','ADMIN_BLOCK'),other=f.put('원도심',1,8,'BOOKED','ADMIN_BULK');
 f.inputs.rangeDeleteIncludeSpecial.checked=true;await f.c.doRangeDelete();assert.ok(!f.records.has(a)&&!f.records.has(b));assert.ok(f.records.has(other));
});
test('range deletion stops on missing recovery backup or post-confirmation changed reservation',async()=>{
 const f=fixture();const id=f.put('동부',1,8);f.c.recoveryBackupReservationsByIds=async()=>null;await f.c.doRangeDelete();assert.ok(f.records.has(id));assert.match(f.alerts.at(-1),/복구점/);
 const g=fixture();const changed=g.put('동부',1,8);g.c.confirm=()=>{g.records.get(changed).name='다른 예약';return true;};await g.c.doRangeDelete();assert.ok(g.records.has(changed));assert.match(g.alerts.at(-1),/변경/);assert.ok(!g.logs.some(x=>x[0]==='backup'));
});
test('range delete permissions are checked and missing venue records remain untouched',async()=>{
 const f=fixture();f.inputs.rangeDeleteVenue.value='국제';await f.c.doRangeDelete();assert.equal(f.logs.length,0);
 const g=fixture();g.records.set('missing-center',{date:g.date,court:1,time:8,uid:'member',status:'BOOKED'});await g.c.doRangeDelete();assert.ok(g.records.has('missing-center'));assert.equal(g.confirms.length,0);
});
