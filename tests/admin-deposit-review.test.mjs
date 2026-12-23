import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {effectiveExpiryPolicy} from '../expiry-server/core.mjs';
import {validVenueSlotId,venueForSlotId,idHash,depositReportKey,activeDepositReports,depositReviewCandidates,depositReviewDeadline,depositReviewRows,depositReviewApproval} from '../push-server/core.mjs';

const now=Date.parse('2026-12-07T08:00:00Z');
const date='2026-12-08',since=now-86400000;
const stamp=ms=>({seconds:Math.floor(ms/1000),nanoseconds:0,toMillis(){return ms;}});
const policy={enabled:true,mode:'unapproved',activeSince:stamp(since),minutes:720};
function row(uid,court,time,at,over={}){
    const requestId='req_group_'+uid;
    return {id:['국제',date,court,time].join('_'),d:{uid,requestId,date,court,time,at:stamp(at),status:'PENDING',center:'국제',
        actorRole:'USER',paymentUid:'TRANSFER',source:'WEB_APP_V10',requestSlotCount:1,name:'테스트 '+uid,phone:'010-SYNTHETIC',
        expiryConsentRequestId:requestId,expiryPolicySinceMs:since,expiryMinutes:720,...over}};
}
const key=d=>depositReportKey(d.requestId,d.at.seconds,d.at.nanoseconds);
const receipt=(row,at=now)=>({recent:[{key:key(row.d),at,until:now+86400000}]});
const a=row('early',1,9,now-3600000), b=row('later',2,9,now-1800000);
const c=row('prior',3,9,now-1800000,{expiryPolicySinceMs:since-1});
const locked=row('locked',4,9,now-1800000);
const noReceipt=row('none',5,9,now-1800000);
const processed=row('done',6,9,now-1800000,{status:'BOOKED'});
const sub=fs.readFileSync(new URL('../push-server/index.mjs',import.meta.url),'utf8');
function callable({admin=true,isSignedIn=true}={}){
    const reads=[];
    const receipts=new Map([a,b,c,locked,processed].map(r=>[idHash(r.d.uid),receipt(r)]));
    const all=[c,b,noReceipt,a,locked,processed].map(r=>({id:r.id,data:()=>r.d}));
    const query={where(...p){reads.push(p);return this;},orderBy(...p){reads.push(p);return this;},
        limit(n){reads.push(n);return this;},async get(){return {docs:all,size:all.length};}};
    const db={collection(name){
        reads.push(name);
        if(name==='reservations')return query;
        if(name==='slot_locks')return {doc:id=>({id,exists:id===locked.id})};
        throw Error('unexpected collection '+name);
    },doc(path){reads.push(path);return {get:async()=>({data:()=>policy})};},getAll:async(...refs)=>refs};
    const context={db,adminRole:async()=>admin,adminScope:async()=>admin?['국제']:[],withinScope:(scope,centers)=>centers.every(c=>scope.includes(c)),effectiveExpiryPolicy,validVenueSlotId,venueForSlotId,depositReports:{doc:id=>({get:async()=>({data:()=>receipts.get(id)}),data:()=>receipts.get(id)})},
        HttpsError:class extends Error{constructor(code,text){super(text);this.code=code;}},
        Date:class extends Date{static now(){return now;}},
        idHash,depositReportKey,activeDepositReports,depositReviewCandidates,depositReviewDeadline,depositReviewRows,depositReviewApproval};
    vm.createContext(context);
    const calls=sub.slice(sub.indexOf("    case 'depositReviewQueue':"),sub.indexOf("    case 'confirmCancellation':"));
    vm.runInContext('async function run(req){const uid=req.auth?.uid,data=req.data??{};if(!uid)throw new HttpsError("unauthenticated");switch(data.action){'+calls+'}}',context);
    return {run:data=>context.run({auth:isSignedIn?{uid:'manager'}:null,data}),reads};
}
test('admin queue returns only live, reported, exact generation and sorts actionable deadlines',async()=>{
    const q=callable(),out=await q.run({action:'depositReviewQueue'});
    assert.deepEqual(Array.from(out.entries,x=>x.name),['테스트 early','테스트 later','테스트 prior','테스트 locked']);
    assert.equal(out.entries[0].deadline,now+11*3600000);
    assert.equal(out.entries[2].deadline,null);
    assert.equal(out.entries[3].deadline,null);
    assert.equal(out.entries[0].phone,undefined);
    assert.ok(q.reads.includes(401));
    assert.ok(q.reads.some(x=>Array.isArray(x)&&x[0]==='date'&&x[2]==='2026-12-07'));
});
test('non-admin cannot read either queue or approval detail',async()=>{
    for(const action of ['depositReviewQueue','depositReviewApproval']){
        const q=callable({admin:false});
        await assert.rejects(q.run({action}),{code:'permission-denied'});
        assert.deepEqual(q.reads,[]);
        await assert.rejects(callable({isSignedIn:false}).run({action}),{code:'unauthenticated'});
    }
});
test('approval only carries an unchanged reported anchor to the existing approval guard',()=>{
    const report=receipt(a), approval=depositReviewApproval([a],a.id,key(a.d),report,now);
    assert.deepEqual(approval.details.map(d=>d.id),[a.id]);
    assert.equal(depositReviewApproval([a],a.id,key(a.d),{},now),null);
    const replaced=row('early',1,9,now-3000000);
    assert.equal(depositReviewApproval([replaced],a.id,key(a.d),report,now),null);
    assert.equal(depositReviewApproval([{...a,d:{...a.d,status:'BOOKED'}}],a.id,key(a.d),report,now),null);
});
test('queue does not present expiry deadlines once policy changed or the full original group is not active',()=>{
    const partial={...a,d:{...a.d,requestSlotCount:2}};
    const groups=depositReviewCandidates([partial],now);
    assert.equal(depositReviewDeadline(groups[0],policy),null);
    const soon={id:'국제_2026-12-07_1_18',d:{...a.d,date:'2026-12-07',time:18}};
    assert.equal(depositReviewDeadline(depositReviewCandidates([soon],now)[0],policy),null);
    assert.equal(depositReviewDeadline(depositReviewCandidates([a],now)[0],{...policy,activeSince:stamp(since+1000)}),null);
    assert.equal(depositReviewDeadline(depositReviewCandidates([a],now)[0],{...policy,mode:'reviewed'}),null);
});
