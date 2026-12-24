import test from 'node:test';
import {validVenueSlotId,bankForReceivedNotice} from '../push-server/core.mjs';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const s=read('push-server/index.mjs');
const segment=(start,end)=>s.slice(s.indexOf(start),s.indexOf(end,s.indexOf(start)));
const guards=segment('const inboxPolicy=', 'const ready=');
const actions=segment("    case 'detail':", '    default:');
const copy=x=>JSON.parse(JSON.stringify(x));

function inbox({uid='member',admin=false}={}){
    const now=Date.parse('2026-12-07T07:35:00Z');
    const rows=Array.from({length:112},(_,i)=>({id:String(i).padStart(64,'0'),
        data:()=>({bookingAt:now-i*60000,role:'member',kind:'received'})}));
    for(const r of rows)r.ref=uid+'/'+r.id;
    const profile={};
    let deleted=[];
    const from=source=>{
        let filtered=[...source],skip=0,n=Infinity;
        const q={
            orderBy:()=>q,offset:i=>{skip=i;return q;},limit:i=>{n=i;return q;},
            where:(_,op,ms)=>{filtered=filtered.filter(r=>op==='<'?r.data().bookingAt<ms:r.data().bookingAt>=ms);return q;},
            select:()=>q,
            doc:id=>{
                const row=source.find(r=>r.id===id);
                return {path:uid+'/'+id,get:async()=>({data:()=>row?.data()}),update:async patch=>{
                    if(!row)throw Object.assign(Error('missing'),{code:5});
                    const prior=row.data();
                    row.data=()=>({...prior,...patch});
                }};
            },get:async()=>({docs:filtered.slice(skip,skip+n),size:filtered.slice(skip,skip+n).length}),
        };
        return q;
    };
    const context={
        Date:class extends Date{static now(){return Date.parse('2026-12-07T07:35:00Z');}},
        bankForReceivedNotice,db:{doc:()=>({get:async()=>({data:()=>({bankName:'테스트은행',bankAccount:'111-111-111'})})}),batch:()=>({delete:ref=>deleted.push(ref.path??ref),commit:async()=>{}})},
        noticeUsers:{doc:()=>({get:async()=>({data:()=>profile}),set:async d=>Object.assign(profile,d)})},
        inboxFor:id=>from(id===uid?rows:[]),adminRole:async id=>id===uid&&admin,noticeIdOk:()=>true,HttpsError:Error,FieldValue:{serverTimestamp:()=>42},
    };
    vm.createContext(context);vm.runInContext(guards,context);
    const action=vm.runInContext('(async(uid,data)=>{switch(data.action){'+actions+'}})',context);
    return {rows,profile,deleted,action,trim:vm.runInContext('trimInbox',context)};
}
test('default retains 100 latest notifications and older pages use 10 or 20 without overflow',async()=>{
    const v=inbox();
    const first=await v.action('member',{action:'inbox'});
    assert.equal(first.total,100); assert.equal(first.entries.length,10);assert.equal(first.pageCount,10);
    const page=await v.action('member',{action:'inbox',page:20,pageSize:20});
    assert.equal(page.page,5);assert.equal(page.entries.length,20);
    assert.equal(page.entries[0].id,v.rows[80].id);assert.equal(page.entries[19].id,v.rows[99].id);
    await v.trim('member');
    assert.deepEqual(v.deleted,v.rows.slice(100).map(r=>r.ref));
});
test('only allowed retention options are accepted; age and count apply together',async()=>{
    const v=inbox();
    for(const r of v.rows.slice(6)){
        const old=r.data();
        r.data=()=>({...old,bookingAt:Date.parse('2026-12-07T07:35:00Z')-8*86400000});
    }
    await assert.rejects(v.action('member',{action:'saveInboxPolicy',count:101,days:0}));
    const result=await v.action('member',{action:'saveInboxPolicy',count:20,days:7});
    assert.deepEqual(copy(result.policy),{count:20,days:7});
    assert.equal((await v.action('member',{action:'inbox'})).total,6);
    await v.trim('member');
    assert.equal(new Set(v.deleted).size,106);
});
test('manual delete removes selected inbox entries, never a reservation or cancellation post',async()=>{
    const v=inbox();
    const result=await v.action('member',{action:'deleteInbox',ids:[v.rows[2].id,v.rows[2].id,v.rows[8].id]});
    assert.equal(result.removed,2);assert.deepEqual(v.deleted,[v.rows[2].ref,v.rows[8].ref]);
    assert.doesNotMatch(segment("    case 'deleteInbox':","    default:"),/reservations|posts|outbox/);
});
test('pending-cancellation link resolves exact original pending slots and skips approved/replaced ones',async()=>{
    const dates=['2099-01-02','2099-01-03'];
    const id1='국제_'+dates[0]+'_1_17', id2='국제_'+dates[1]+'_2_19';
    const row=(date,court,time)=>({status:'PENDING',uid:'member',date,center:'국제',court,time,name:'회원',at:{seconds:450}});
    const data=new Map([[id1,row(dates[0],1,17)],[id2,row(dates[1],2,19)]]);
    const c={
        db:{getAll:async(...refs)=>refs.map(id=>({id,data:()=>data.get(id)})),collection:()=>({doc:id=>id})},
        validVenueSlotId,cancellationSlot:()=>true,removalKey:(id,d)=>id+':'+d.at.seconds,safeLine:x=>x,
    };
    const resolve=vm.runInNewContext(segment('async function resolvePendingCancellation','async function enqueue(base)')+'resolvePendingCancellation',c);
    const item={pendingOwner:'member',pendingSlots:[id1,id2].map(id=>({id,key:id+':450'}))};
    assert.equal((await resolve(item,Date.now())).details.length,2);
    data.get(id1).status='BOOKED'; data.get(id2).at.seconds=451;
    assert.equal(await resolve(item,Date.now()),null);
    const admin=read('js/admin-actions.js');
    assert.match(admin,/await db\.runTransaction\([\s\S]*d\?\.status!=='PENDING'[\s\S]*reservationApprovalIdentity\(d\)!==entries\[i\]\.identity[\s\S]*tx\.delete\(doc\.ref\)/);
});

test('badge counts only new visible notifications, across pages, and marks only an explicitly opened detail',async()=>{
    const v=inbox();
    const staff=v.rows[1], old=staff.data();
    staff.data=()=>({...old,role:'admin'});
    const view=()=>v.action('member',{action:'inboxUnread'});
    assert.equal((await view()).unread,13);
    assert.equal((await v.action('member',{action:'inbox',page:1})).unread,13);
    assert.equal((await v.action('member',{action:'inbox',page:2})).entries[0].unread,true);
    assert.equal((await v.action('member',{action:'inbox',page:2})).entries[3].unread,false);
    assert.equal((await v.action('other',{action:'inboxUnread'})).unread,0);
    await assert.rejects(v.action('member',{action:'detail',id:staff.id,markRead:true}));
    await assert.rejects(v.action('other',{action:'detail',id:v.rows[0].id,markRead:true}));
    await v.action('member',{action:'detail',id:v.rows[0].id});
    assert.equal((await view()).unread,13);
    await v.action('member',{action:'detail',id:v.rows[0].id,markRead:true});
    await v.action('member',{action:'detail',id:v.rows[0].id,markRead:true});
    assert.equal((await view()).unread,12);
    await v.action('member',{action:'saveInboxPolicy',count:10,days:7});
    assert.equal((await view()).unread,8);
});
