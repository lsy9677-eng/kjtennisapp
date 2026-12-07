import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const server=read('push-server/index.mjs');
const board=read('js/board.js');
const ui=read('js/reservation-ui.js');
const postId='AbCd1234567890EfGhIj';
const account='농협 123-4567-8900 가상회원';
const secret='[예약 취소 요청]\n환불 계좌: '+account;
const slice=(text,a,b)=>text.slice(text.indexOf(a),text.indexOf(b,text.indexOf(a)));
function backend(activate=true){
    const data=new Map([['users/member',{name:'테스트예약자'}],['users/admin',{isAdmin:true}],['users/stranger',{}]]);
    const notices=[];
    const ref=(prefix,id)=>({id, key:prefix+'/'+id, get:async()=>snap(prefix+'/'+id)});
    const snap=key=>({exists:data.has(key), data:()=>data.get(key)});
    const tx={
        get:async a=>a==='admin-query'?{docs:[{id:'admin'}]}:a==='settings'?{data:()=>({member:activate,admin:activate,memberSince:0,adminSince:0})}:snap(a.key),
        create:(r,d)=>{assert(!data.has(r.key));data.set(r.key,d);},
        set:(r,d)=>data.set(r.key,d),
        update:(r,d)=>data.set(r.key,{...data.get(r.key),...d}),
        delete:r=>data.delete(r.key),
    };
    const collection=name=>({doc:id=>ref(name,id),where:()=>({limit:()=> 'admin-query'})});
    const context={
        postIdOk:id=>/^[A-Za-z0-9]{20}$/.test(id),refundPosts:collection('private'),publicPosts:collection('posts'),
        db:{collection,runTransaction:async fn=>fn(tx)},
        normalizeSettings:x=>x,ready:()=>true,settingsRef:'settings',seen:collection('seen'),
        idHash:x=>x,FieldValue:{serverTimestamp:()=> 'server-time'},safeLine:x=>x,
        stageNotice:(_,n)=>notices.push(n),adminRole:async uid=>data.get('users/'+uid)?.isAdmin===true,
        HttpsError:class extends Error{constructor(code,message){super(message);this.code=code;}},
    };
    const cases=slice(server,"    case 'saveRefundPost':","    case 'cancelRequest':");
    const api=vm.runInNewContext('(async (uid,data)=>{switch(data.action){'+cases+'}})',context);
    const submit=(uid='member',extra={})=>api(uid,{action:'saveRefundPost',postId,title:'내 예약 취소',content:secret,international:true,...extra});
    const open=uid=>api(uid,{action:'refundPost',postId});
    return {api,submit,open,data,notices};
}
test('refund form saves a public placeholder and only authenticated owner/admin can read details',async()=>{
    const b=backend();assert.equal((await b.submit()).queued,true);
    assert.equal(JSON.stringify(b.data.get('posts/'+postId)).includes(account),false);
    await assert.rejects(b.open('stranger'),{code:'not-found'});
    assert.equal((await b.open('member')).canCopyRefund,false);
    assert.equal((await b.open('admin')).canCopyRefund,true);
    assert.equal((await b.open('admin')).content,secret);
    await assert.rejects(b.submit('admin',{edit:true}),{code:'permission-denied'});
});
test('new admin refund notice links exactly one post, does not leak private text and is idempotent',async()=>{
    const b=backend();await b.submit();await b.submit();
    const admins=b.notices.filter(n=>n.role==='admin');
    assert.equal(admins.length,1);
    assert.equal(admins[0].kind,'refund_requested');
    assert.equal(admins[0].postId,postId);
    assert(!JSON.stringify(b.notices).includes(account));
    assert(!JSON.stringify(b.notices).includes(secret));
    assert(b.notices.filter(n=>n.role==='member').every(n=>!n.postId));
    assert.match(server,/item.role==='admin'&&item.kind==='refund_requested'&&postIdOk\(item.postId\)/);
    assert.match(server,/stageNotice[\s\S]*?state:'queued',title,lockedScreenBody\}/);
});
test('refund request can be saved without notices when the audience is off',async()=>{
    const b=backend(false);assert.equal((await b.submit()).queued,false);
    assert.equal(b.notices.length,0);
    assert.equal((await b.open('admin')).content,secret);
});
test('copy only extracts a single clearly marked refund account row',()=>{
    const extract=vm.runInNewContext(slice(board,'function readRefundAccount','async function showPrivateRefundPost')+'\nreadRefundAccount');
    assert.equal(extract(secret),account);
    assert.equal(extract('금액: 1234567원\n연락처: 010-0000-0000'),'');
    assert.equal(extract(secret+'\n환불 계좌 정보: 111-2222'),'');
    assert.equal(extract('환불 계좌: 없음'),'');
});
test('batch selection re-fetches the exact owned slot from the server, never falls back to another booking',async()=>{
    let row={center:'국제',date:'2099-01-02',court:3,time:17,status:'BOOKED',ownerId:'member',requestId:'g1',at:{seconds:2,nanoseconds:4}};
    const c={_reservationUiIsMine:()=>false,db:{collection:()=>({doc:id=>({get:async opt=>{
        assert.equal(opt.source,'server');return {id,exists:Boolean(row),data:()=>row};
    }})})}};
    const {stamp,get}=vm.runInNewContext(slice(ui,'function memberGridSlotStamp','async function requestPendingMemberCancellation')+
        '\n({stamp:memberGridSlotStamp,get:getMemberGridCancelTarget})',c);
    const mode={uid:'member',center:'국제',date:row.date}, item={id:'r',stamp:stamp(row)};
    assert.equal((await get(item,mode)).status,'BOOKED');
    assert.equal(await get(item,{...mode,uid:'other'}),null);
    row={...row,requestId:'g2'};assert.equal(await get(item,mode),null);
    row=undefined;assert.equal(await get(item,mode),null);
});
