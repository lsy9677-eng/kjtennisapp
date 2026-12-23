import test from 'node:test';
import assert from 'node:assert/strict';
import { findExpiryCandidates, assessGroup, cutoffMillis, cancelGroup, policyChange, auditId, POLICY_COLLECTION as PC, AUDIT_COLLECTION as AC } from '../expiry-server/core.mjs';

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

function mockCandidateQuery(rows, { onRead = () => {}, error } = {}) {
    const filters = [];
    const pages = [];
    const docs = rows.map((row,i) => ({id:String(i), data:()=>row}));
    let limit, sort, projection, scope;
    const run = cursor => async () => {
        onRead();
        if (error) throw error;
        const matched = docs.filter(doc => filters.every(([field,op,want]) => {
            const value = doc.data()[field];
            if (op === '==') return value === want;
            if (op === 'in') return want.includes(value);
            if (op === '>=') return value?.toMillis() >= want.toMillis();
            if (op === '<=') return value?.toMillis() <= want.toMillis();
        })).sort((a,b)=>b.data().at.toMillis()-a.data().at.toMillis() || b.id.localeCompare(a.id));
        const page = matched.slice(cursor ? matched.findIndex(doc=>doc.id===cursor.id)+1 : 0).slice(0,limit)
            .map(doc=>({id:doc.id,data:()=>Object.fromEntries(projection.map(k=>[k,doc.data()[k]]))}));
        pages.push(page.length);
        return {size:page.length,docs:page};
    };
    const query = {
        where(...filter){filters.push(filter);return query},
        orderBy(...value){sort=value;return query},
        select(...value){projection=value;return query},
        limit(n){limit=n;return query},
        startAfter(doc){return {get:run(doc)}},
        get:run(null),
    };
    return {filters,pages,config:()=>({sort,projection,scope}),collection(value){scope=value;return query}};
}
async function drain(it) {
    const rows=[];
    for await (const row of it) rows.push(row);
    return rows;
}
test('scheduled discovery ignores other records, respects due/cohort boundaries and deduplicates across tied pages',async()=>{
    const sample = rows()[0].data;
    const relevant = Array.from({length:105},(_,i)=>({...sample,requestId:'req'+i}));
    const exclusions = [
        {status:'BOOKED'}, {center:'unknown'}, {paymentUid:'CARD'}, {actorRole:'ADMIN'},
        {source:'import'}, {expiryPolicySinceMs:policy.activeSince.toMillis()-1},
        {expiryMinutes:60}, {at:ts(at.toMillis()+1)}, {at:ts(policy.activeSince.toMillis()-1)}
    ].flatMap(change=>Array.from({length:100},()=>({...sample,requestId:'not-a-candidate',...change})));
    const db=mockCandidateQuery([...relevant,...exclusions,{...relevant[104]},{...sample,requestId:''}]);
    const results = await drain(findExpiryCandidates(db,policy,at,now,()=>now));
    assert.deepEqual(results.slice().sort(), relevant.map(x=>x.requestId).sort());
    assert.deepEqual(db.pages,[100,7]);
    assert.deepEqual(db.config(),{sort:['at','desc'],projection:['at','requestId'],scope:'reservations'});
});
test('missing index stops without broad scan and time limits do not enumerate more candidates',async()=>{
    const error=Error('FAILED_PRECONDITION: index not ready');
    let reads=0;
    const fail=mockCandidateQuery([],{error,onRead:()=>reads++});
    await assert.rejects(drain(findExpiryCandidates(fail,policy,at,now,()=>now)),error);
    assert.equal(reads,1);
    const late=mockCandidateQuery(rows().map(r=>r.data),{onRead:()=>reads++});
    assert.deepEqual(await drain(findExpiryCandidates(late,policy,at,now,()=>now+95_000)),[]);
    assert.equal(reads,1);
});
