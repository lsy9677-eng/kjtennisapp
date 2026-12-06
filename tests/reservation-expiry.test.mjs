import test from 'node:test';
import assert from 'node:assert/strict';
import { assessGroup, cutoffMillis, cancelGroup, policyChange, auditId, POLICY_COLLECTION as PC, AUDIT_COLLECTION as AC } from '../expiry-server/core.mjs';

const minute=60_000;
const now=Date.parse('2026-12-07T11:00:00+09:00');
const ts=n=>({toMillis:()=>n});
const at=ts(now-120*minute);
const policy={enabled:true,mode:'reviewed',minutes:120,activeSince:ts(now-180*minute),reviewedThrough:at};
const rows=()=>{
    const base={requestId:'r1',uid:'u1',name:'Test member',phone:'not retained',requestSlotCount:2,
        expiryConsentRequestId:'r1',expiryPolicySinceMs:policy.activeSince.toMillis(),expiryMinutes:120,center:'국제',date:'2026-12-07',court:1,at,status:'PENDING',paymentUid:'TRANSFER',actorRole:'USER',source:'WEB_APP_V10'};
    return [13,14].map(time=>({id:'국제_2026-12-07_1_'+time,data:{...base,time}}));
};

test('turning off stops the cutoff and unchanged saves preserve the cohort',()=>{
    assert.equal(cutoffMillis({...policy,enabled:false},now),null);
    assert.equal(policyChange(policy,{enabled:true,minutes:120,mode:'reviewed'},ts(now)),null);
    const edited=policyChange(policy,{enabled:true,minutes:60,mode:'reviewed'},ts(now));
    assert.equal(edited.activeSince.toMillis(),now);
    assert.equal(edited.reviewedThrough,null);
    assert.equal(assessGroup(rows(),edited,now),null);
});
test('reviewed mode needs both a completed bank comparison and elapsed deadline',()=>{
    assert.equal(assessGroup(rows(),{...policy,reviewedThrough:null},now),null);
    assert.equal(assessGroup(rows(),policy,now-1),null);
    assert.equal(assessGroup(rows(),{...policy,reviewedThrough:ts(at.toMillis()-1)},now),null);
    const eligible=assessGroup(rows(),policy,now);
    assert.equal(eligible.dueAtMs,now);
    assert.equal(eligible.slots.length,2);
    assert.ok(!('phone' in eligible));
});
test('skip paid, card, manually blocked and unknown reservations',()=>{
    const exclude=[
        {status:'BOOKED'},{status:'BLOCKED'},{paymentUid:'imp_example'},
        {approvedAt:at},{paidAt:at},{paymentConfirmedAt:at},{paymentStatus:'PAID'},
        {actorRole:'ADMIN'},{expiryHold:true},{at:null},{center:'동부'},
        {requestSlotCount:3},{expiryPolicySinceMs:null},{expiryMinutes:119},{requestId:'different'},{source:'manual'}
    ];
    for (const change of exclude) {
        const input=rows();
        Object.assign(input[1].data,change);
        assert.equal(assessGroup(input,policy,now),null,JSON.stringify(change));
    }
});
test('all original slots must match, not partly cancel or cancel slots already started',()=>{
    assert.equal(assessGroup(rows().slice(0,1),policy,now),null);
    assert.equal(assessGroup(rows(),policy,Date.parse('2026-12-07T13:00:00+09:00')),null);
    const held=rows();
    held[0].hasLock=true;
    assert.equal(assessGroup(held,policy,now),null);
});
function fakeDb(input, p=policy, lock=false) {
    const values=new Map([[PC+'/policy',p],...input.map(r=>['reservations/'+r.id,r.data])]);
    const writes=[];
    const ref=key=>({key});
    const docs=input.map(r=>({id:r.id,ref:ref('reservations/'+r.id),data:()=>values.get('reservations/'+r.id)}));
    return {writes, values, collection:c=>({doc:id=>ref(c+'/'+id),where:()=>({limit:()=>({query:true})})}),
        runTransaction:async fn=>{
            const txWrites=[];
            const result=await fn({
                get:async r=>r.query ? {empty:!docs.length,size:docs.length,docs} :
                    {exists:values.has(r.key),data:()=>values.get(r.key)},
                getAll:async (...refs)=>refs.map(()=>({exists:lock})),
                create:(r,data)=>txWrites.push(['create',r.key,data]),
                delete:r=>txWrites.push(['delete',r.key])
            });
            for (const [action,key,data] of txWrites) {
                if(action==='create') values.set(key,data); else values.delete(key);
            }
            writes.push(...txWrites);
            return result;
        }};
}
const clock={serverTimestamp:()=>ts(now)};
test('canceling a request writes a single audit and releases all its slots in one transaction',async()=>{
    const db=fakeDb(rows());
    assert.equal(await cancelGroup(db,'r1',now,clock),true);
    assert.deepEqual(db.writes.map(w=>w[0]),['create','delete','delete']);
    assert.ok(db.values.has(AC+'/'+auditId('r1')));
    assert.equal(await cancelGroup(db,'r1',now,clock),false);
    assert.equal(db.writes.length,3);
});
test('latest payment approval, disabled policy, or an existing lock keeps every slot and writes no audit',async()=>{
    const approved=rows();
    approved[0].data.status='BOOKED';
    for(const db of [fakeDb(approved),fakeDb(rows(),{...policy,enabled:false}),fakeDb(rows(),policy,true)]) {
        assert.equal(await cancelGroup(db,'r1',now,clock),false);
        assert.equal(db.writes.length,0);
    }
});

test('selected unapproved mode does not need ledger reconciliation but still honors the deadline',()=>{
    const active={...policy,mode:'unapproved',reviewedThrough:null};
    assert.equal(assessGroup(rows(),active,now-1),null);
    assert.ok(assessGroup(rows(),active,now));
    const noNotice=rows();
    noNotice[0].data.expiryPolicySinceMs=null;
    assert.equal(assessGroup(noNotice,active,now),null);
});
