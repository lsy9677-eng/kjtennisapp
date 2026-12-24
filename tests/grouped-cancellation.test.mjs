import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';
import {idHash,planGroupedCancellation} from '../push-server/core.mjs';
const at=Date.parse('2026-12-07T04:00Z');
const prefs={member:true,admin:true};
const slot=(uid,court,time,date='2026-12-08')=>({uid,name:uid,date,status:'BOOKED',slots:[{court,time}]});
test('four consecutive cancellations create one four-hour notice per recipient',()=>{
    const rows=[10,11,12,13].map(h=>slot('member',1,h));
    const notices=planGroupedCancellation(rows,'click-1',at,prefs,['staff','staff']);
    assert.equal(notices.length,2);
    assert.deepEqual(notices.map(n=>n.uid),['staff','member']);
    for(const n of notices){
        assert.match(n.title,/4시간/);
        assert.match(n.body,/1코트 10~14시/);
    }
    assert.doesNotMatch(notices[1].body,/예약자/);
    assert.notEqual(notices[0].id,notices[1].id);
    assert.deepEqual(notices,planGroupedCancellation(rows,'click-1',at,prefs,['staff']));
    assert.notEqual(notices[0].id,planGroupedCancellation(rows,'click-2',at,prefs,['staff'])[0].id);
});
test('one admin summary, separate members, and no leaking other members schedule',()=>{
    const rows=[slot('A',1,10),slot('B',4,16),slot('A',2,12,'2026-12-09')];
    const n=Object.fromEntries(planGroupedCancellation(rows,'click',at,prefs,['staff']).map(x=>[x.uid,x]));
    assert.match(n.staff.title,/3시간/);
    assert.match(n.staff.body,/예약자: A[\s\S]*예약자: B/);
    assert.doesNotMatch(n.A.body,/4코트|16~17시/);
    assert.doesNotMatch(n.B.body,/1코트|2코트|12-09/);
    assert.equal(planGroupedCancellation(rows,'click',at,{member:false,admin:true,adminSince:at+1},['staff']).length,0);
    const ownAndStaff=planGroupedCancellation(rows,'click',at,prefs,['A']).filter(x=>x.uid==='A');
    assert.equal(ownAndStaff.length,2);assert.notEqual(ownAndStaff[0].id,ownAndStaff[1].id);
    assert.match(ownAndStaff.find(x=>x.role==='admin').body,/예약자: B/);assert.doesNotMatch(ownAndStaff.find(x=>x.role==='member').body,/예약자: B/);
});
test('browser atomically stages an operation marker with exactly the same slot keys as the server',async()=>{
    const script=fs.readFileSync(new URL('../js/admin-actions.js',import.meta.url),'utf8');
    const fn=script.slice(script.indexOf('async function writeCancellationGroup'),script.indexOf('let pendingGroupIdentities'));
    const stamp={seconds:42,nanoseconds:1},markerDate=Symbol('server timestamp');
    const groupId='ABCDEFGHIJKLMNOPQRST';
    const ctx=vm.createContext({crypto:webcrypto,TextEncoder,auth:{currentUser:{uid:'synthetic-admin'}},
        db:{collection:path=>{assert.equal(path,'recovery_points');return {doc:(id=groupId)=>({id})};}},
        firebase:{firestore:{FieldValue:{serverTimestamp:()=>markerDate}}}});
    vm.runInContext(fn,ctx);
    const mock=(time)=>({id:'국제_2026-12-08_1_'+time,data:()=>({center:'국제',status:'BOOKED',uid:'member',date:'2026-12-08',court:1,time,at:stamp,requestId:'r'})});
    const rows=[mock(10),mock(11)],writes=new Map();
    const writer={set:(ref,value)=>writes.set(ref.id,value)};
    await ctx.writeCancellationGroup(writer,rows.slice(0,1));
    assert.equal(writes.size,0);
    await ctx.writeCancellationGroup(writer,rows);
    assert.equal(writes.size,3);
    assert.equal(writes.get(groupId).slots.length,2);
    for(const row of rows){
        const key=idHash(JSON.stringify([row.id,'member','r','42:1']));
        assert.equal(writes.get('notice_cancel_'+key).group,groupId);
        assert.equal(writes.get('notice_cancel_'+key).noticeMarkerAt,markerDate);
        assert.ok(writes.get(groupId).slots.some(s=>s.key===key));
    }
});
