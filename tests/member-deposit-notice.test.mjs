import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';
import {idHash,normalizeSettings,depositReportKey,depositReportGroup,planDepositNotices,activeDepositReports,depositReportApproval} from '../push-server/core.mjs';

const now=Date.parse('2026-12-07T07:00:00Z');
const day='2026-12-09';
const at={seconds:Math.floor(now/1000),nanoseconds:123000000,toMillis(){return this.seconds*1000+123;}};
const requestId='req_abcdef';
const id=(h)=>'국제_'+day+'_1_'+h;
function row(h,over={}){
    return {id:id(h),d:{uid:'member',name:'가상 회원',phone:'01000001111',center:'국제',date:day,court:1,time:h,
        status:'PENDING',paymentUid:'TRANSFER',actorRole:'USER',source:'WEB_APP_V10',requestId,at,transferQuoteWon:16000,requestSlotCount:2,...over}};
}
const key=depositReportKey(requestId,at.seconds,at.nanoseconds);
const source=fs.readFileSync(new URL('../push-server/index.mjs',import.meta.url),'utf8');

test('server accepts only the signed-in owner, exact active anchor, and same transfer group',()=>{
    const rows=[row(10),row(11),row(12,{uid:'other'}),row(13,{status:'BOOKED'}),row(14,{paymentUid:'CARD'}),
        row(15,{at:{...at,nanoseconds:0}})];
    const g=depositReportGroup(rows,'member',id(10),key,now);
    assert.deepEqual(g.slots,[{court:1,time:10},{court:1,time:11}]);
    assert.equal(depositReportGroup(rows,'stranger',id(10),key,now),null);
    assert.equal(depositReportGroup(rows,'member',id(13),key,now),null);
    assert.equal(depositReportGroup(rows,'member',id(15),key,now),null);
    assert.equal(depositReportGroup(rows,'member',id(10),key,Date.parse('2026-12-09T11:00:00+09:00')),null);
    const notices=planDepositNotices(g,16000,now,['admin','admin','member']);
    assert.equal(notices.length,1);
    assert.match(notices[0].body,/16,000원/);
    assert.match(notices[0].body,/입금이 확인된 것은 아니에요/);
    assert.doesNotMatch(notices[0].lockedScreenBody,/16,000|가상|010/);
    const target=depositReportApproval(rows,notices[0],now);
    assert.deepEqual(target.details.map(s=>s.id),[id(10),id(11)]);
    assert.equal(depositReportApproval([row(10,{status:'BOOKED'})],notices[0],now),null);
});

function callable({prefs={admin:true},adminIds=['admin'],uid='member'}={}){
    const start=source.indexOf("    case 'depositReportStatus':"),end=source.indexOf("    case 'confirmCancellation':",start);
    const writes=[],staged=[];
    let receipt;
    const snapshot=data=>({data:()=>data});
    const query={docs:[row(10),row(11)].map(r=>({id:r.id,data:()=>r.d}))};
    const tx={async get(ref){
        if(ref==='users/'+uid)return snapshot({});
        if(ref==='pending')return query;
        if(ref==='admins')return {docs:adminIds.map(id=>({id}))};
        if(ref==='receipt/'+idHash(uid))return snapshot(receipt);
        if(ref==='settings')return snapshot(prefs);
        throw Error('unexpected read: '+ref);
    },set(ref,data){assert.ok(ref.startsWith('receipt/'));receipt=data;writes.push(ref);}};
    class HttpsError extends Error {constructor(code,msg){super(msg);this.code=code;}}
    const ctx={uid,depositReportKey,depositReportGroup,planDepositNotices,activeDepositReports,normalizeSettings,idHash,
        HttpsError,ready:()=>true,settingsRef:'settings',Date:{now:()=>now},stageNotice:(_tx,entry,push)=>staged.push({entry,push}),
        depositReports:{doc:key=>({value:'receipt/'+key,get:async()=>snapshot(receipt)})}};
    // Firestore refs are objects in production; normalize only the mock receipt ref.
    const get=tx.get.bind(tx),set=tx.set.bind(tx);
    tx.get=ref=>get(ref?.value??ref);tx.set=(ref,d)=>set(ref?.value??ref,d);
    ctx.db={runTransaction:f=>f(tx),collection:n=>({doc:id=>n+'/'+id,where:()=>({limit:()=>n==='users'?'admins':'pending'})})};
    vm.createContext(ctx);vm.runInContext('async function run(data){switch(data.action){'+source.slice(start,end)+'}}',ctx);
    return {run:ctx.run,writes,staged};
}
const payload={action:'reportDeposit',anchor:id(10),requestId,seconds:at.seconds,nanos:at.nanoseconds,amount:16000};
test('report writes one durable receipt and one admin event, never booking state; repeat is idempotent',async()=>{
    const f=callable();
    const result=await f.run(payload);
    assert.equal(result.received,true);assert.equal(result.push,true);
    assert.deepEqual(Array.from((await f.run({action:'depositReportStatus'})).keys),[key]);
    assert.equal((await f.run({...payload,anchor:id(11)})).duplicate,true);
    assert.equal(f.staged.length,1);assert.equal(f.staged[0].push,true);
    assert.equal(f.writes.length,1);
    await assert.rejects(callable({uid:'other'}).run(payload),e=>e.code==='failed-precondition');
    await assert.rejects(callable().run({...payload,nanos:0}),e=>e.code==='failed-precondition');
    assert.match(source,/if\(item.kind==='deposit_reported'\)[\s\S]*?depositReportApproval\(rows/);
});
test('push preference is honored but administrators retain the receipt in their app inbox',async()=>{
    const f=callable({prefs:{admin:false}});
    assert.equal((await f.run(payload)).push,false);
    assert.equal(f.staged[0].push,false);assert.equal(f.staged[0].entry.kind,'deposit_reported');
    await assert.rejects(callable({adminIds:[]}).run(payload),e=>e.code==='failed-precondition');
});

async function memberApp(rows= [row(10),row(11)],reported=[]){
    const script=fs.readFileSync(new URL('../js/deposit-notice.js',import.meta.url),'utf8');
    const listeners={},elements=new Map(),calls=[];
    const el=id=>{
        if(!elements.has(id))elements.set(id,{open:false,hidden:false,value:'',style:{},
            showModal(){this.open=true;},close(){this.open=false;},addEventListener(){}});
        return elements.get(id);
    };
    const user={uid:'member'};
    const auth={currentUser:user,onAuthStateChanged(){}};
    const docs=list=>({size:list.length,docs:list.map(x=>({id:x.id,data:()=>x.d})),forEach(fn){this.docs.forEach(fn);}});
    let error=false,keys=[...reported];
    const query={where(){return this;},limit(){return this;},get:async()=>docs(rows)};
    const context={document:{getElementById:el,visibilityState:'visible',addEventListener(){}},crypto:webcrypto,TextEncoder,Intl,
        Date:class extends Date{static now(){return now;}},APP_ENV:{mode:'production'},location:{origin:'https://example.test',hash:''},
        sessionStorage:{getItem:()=>null},auth,currentUser:user,isAdmin:false,admPh:'0551234567',openMyResList(){},
        db:{collection:()=>({...query,doc:id=>({get:async()=>({data:()=>rows.find(x=>x.id===id)?.d})})})},
        formatCourtTimeSummary:slots=>slots.map(x=>x.time).join(', '),navigator:{userAgent:'Android'},window:{
            addEventListener:(n,cb)=>{listeners[n]=cb;},
            readBookingDepositReports:async()=>({keys}),
            sendBookingDepositReport:async data=>{calls.push(data);if(error)throw Error('temporary');keys=[key];return {received:true,key,push:true};},
        }};
    vm.createContext(context);vm.runInContext(script,context);
    listeners.DOMContentLoaded();await context.window.refreshMemberDepositBanner(user.uid,true);
    return {el,window:context.window,calls,setError:()=>{error=true;}};
}
test('home hides only after explicit accepted report; another pending reservation remains visible',async()=>{
    const other=row(12,{requestId:'req_other1'});
    const app=await memberApp([row(10),row(11),other]);
    assert.equal(app.el('memberDepositBanner').hidden,false);
    await app.window.openMemberDepositNotice(id(10));
    assert.equal(app.calls.length,0);
    await app.el('depositReportSend').onclick();
    assert.equal(app.calls.length,1);
    assert.equal(app.el('memberDepositBanner').hidden,false);
    assert.equal(app.el('memberDepositBannerOpen').textContent,'입금 완료 알리기');
    assert.equal(app.el('depositReportSend').disabled,true);
    const reOpened=await memberApp([row(10),row(11)],[key]);
    assert.equal(reOpened.el('memberDepositBanner').hidden,true);
});
test('one accepted report immediately hides its home prompt, without changing booking status; error leaves it available',async()=>{
    const app=await memberApp();
    await app.window.openMemberDepositNotice(id(10));await app.el('depositReportSend').onclick();
    assert.equal(app.el('memberDepositBanner').hidden,true);
    const failed=await memberApp();failed.setError();
    await failed.window.openMemberDepositNotice(id(10));await failed.el('depositReportSend').onclick();
    assert.equal(failed.el('memberDepositBanner').hidden,false);
    assert.equal(failed.el('depositReportSend').disabled,false);
});
