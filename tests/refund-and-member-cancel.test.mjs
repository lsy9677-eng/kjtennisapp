import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {knownVenue,managedVenueIds,refundBookingSlots,refundBookingSummary,verifiedRefundAccount,readPriorRefundAccount,refundPublicVenue,refundBoardVenueAllowed,refundPostVenue,validRefundSelection,validVenueSlotId,refundSelectedSlot} from '../push-server/core.mjs';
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
    const notices=[],queries=[];
    let serial=0;
    const checkedHistory=(field,op,uid)=>({
        limit:n=>({select:(...fields)=>({get:async()=>{
            queries.push({field,op,uid,n,fields});
            const rows=[...data].filter(([key,d])=>key.startsWith('private/')&&d.uid===uid).slice(0,n);
            return {size:rows.length,docs:rows.map(([,d])=>({data:()=>d}))};
        }})})
    });
    const ref=(prefix,id)=>({id, key:prefix+'/'+id, get:async()=>snap(prefix+'/'+id)});
    const snap=key=>({exists:data.has(key), data:()=>data.get(key)});
    const tx={
        getAll:async(...args)=>args.map(ref=>({id:ref.id,...snap(ref.key)})),
        get:async a=>a==='admin-query'?{docs:[{id:'admin'}]}:a==='settings'?{data:()=>({member:activate,admin:activate,memberSince:0,adminSince:0})}:snap(a.key),
        create:(r,d)=>{assert(!data.has(r.key));data.set(r.key,d);},
        set:(r,d)=>data.set(r.key,d),
        update:(r,d)=>data.set(r.key,{...data.get(r.key),...d}),
        delete:r=>data.delete(r.key),
    };
    const collection=name=>({doc:id=>ref(name,id),where:()=> 'admin-query'});
    const context={
        knownVenue,developerUid:async()=>'owner',venueName:c=>c,managedVenueIds,withinScope:(scope,centers)=>centers.every(c=>scope.includes(c)),adminScope:async uid=>managedVenueIds(data.get('users/'+uid)),scopedAdminDocs:async(docs,centers)=>docs.filter(d=>centers.every(c=>managedVenueIds(data.get('users/'+d.id)).includes(c))),
        refundBookingSlots,refundBookingSummary,verifiedRefundAccount,readPriorRefundAccount,refundPublicVenue,refundBoardVenueAllowed,refundPostVenue,validRefundSelection,validVenueSlotId,
        postIdOk:id=>/^[A-Za-z0-9]{20}$/.test(id),refundAccountPointers:collection('pointers'),refundPosts:{...collection('private'),where:checkedHistory},publicPosts:collection('posts'),
        db:{collection,runTransaction:async fn=>fn(tx),getAll:async(...args)=>{
            const options=args.pop();
            const fields=options.fieldMask;
            queries.push({fields});
            return args.map(ref=>({id:ref.id,exists:data.has(ref.key),data:()=>
                Object.fromEntries(fields.map(field=>[field,data.get(ref.key)?.[field]]))}));
        }},
        normalizeSettings:x=>x,ready:()=>true,settingsRef:'settings',seen:collection('seen'),
        idHash:x=>x,FieldValue:{serverTimestamp:()=>{const ms=++serial;return {toMillis:()=>ms};}},safeLine:x=>x,
        stageNotice:(_,n)=>notices.push(n),adminRole:async uid=>data.get('users/'+uid)?.isAdmin===true,
        HttpsError:class extends Error{constructor(code,message){super(message);this.code=code;}},
    };
    const cases=slice(server,"    case 'lastRefundAccount':","    case 'cancelRequest':");
    const api=vm.runInNewContext('(async (uid,data)=>{switch(data.action){'+cases+'}})',context);
    const submit=(uid='member',extra={})=>api(uid,{action:'saveRefundPost',postId,title:'내 예약 취소',content:secret,international:true,...extra});
    const open=uid=>api(uid,{action:'refundPost',postId});
    return {api,submit,open,data,notices,queries};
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
    assert.match(server,/stageNotice[\s\S]*?state:'queued',title,lockedScreenBody,center:target\.center/);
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


const schedule='[취소 대상]\n- 2026-12-07 2코트 13:00 (환불예정: 2,500원)\n- 2026-12-07 2코트 14:00 (환불예정: 2,500원)\n\n------------------';
test('qualified bookings reach admin lock screen without name or arbitrary/private text',async()=>{
    const b=backend();
    const content='연락처: 010-1234-5678\n'+schedule+'\n환불 계좌: '+account+'\n2026-12-08 8코트 10:00 (free text)';
    const saved=await b.submit('member',{content,title:'Do not leak title'});
    assert.deepEqual(saved.slots,[{date:'2026-12-07',court:2,time:13},{date:'2026-12-07',court:2,time:14}]);
    const notice=b.notices.find(n=>n.role==='admin');
    assert.equal(notice.lockedScreenBody,'2026-12-07 2코트 13:00~15:00');
    assert.equal(notice.body,'예약자: 테스트예약자\n2026-12-07 2코트 13:00~15:00');
    const receipt=b.notices.find(n=>n.role==='member');
    assert.match(receipt.lockedScreenBody,/2026-12-07 2코트 13:00~15:00/);
    assert.match(receipt.body,/아직 취소 또는 환불이 완료된 것은 아니에요/);
    assert.doesNotMatch(receipt.body+receipt.lockedScreenBody,/테스트예약자/);

    assert(!JSON.stringify(b.notices).match(/010-1234-5678|123-4567-8900|2026-12-08|Do not leak/));
    const replay=await b.submit('member',{content:'Other draft'});
    assert.deepEqual(replay.slots,saved.slots);
    assert.equal(b.notices.filter(n=>n.role==='admin').length,1);
});
test('extractor rejects malformed or duplicate booking blocks instead of leaking arbitrary text',()=>{
    for(const bad of [schedule.replace('2026-12-07','2026-02-30'),schedule.replace('2코트','9코트'),
        schedule.replace('13:00','24:00'),schedule+'\n[취소 대상]',schedule.replace('2,500원','비밀 계좌 12345678')]){
        assert.deepEqual(refundBookingSlots(bad),[]);
    }
    const many=Array.from({length:6},(_,i)=>({date:'2026-12-07',court:i+1,time:13}));
    const result=refundBookingSummary(many,3);
    assert.match(result,/외 3개 시간대$/);
    assert(!result.includes('4코트'));
});
test('autofill ignores caller-supplied identity and reads latest valid private account for the authenticated member only',async()=>{
    const b=backend();
    const structured={bank:'새 은행',number:'00123456987',holder:'박회원'};
    const first=await b.submit();
    assert.equal(first.saved,true);
    await b.submit('member',{postId:'AbCd1234567890EfGhI1',content:'환불 계좌: 새 은행 00123456987 박회원',refundAccount:structured});
    await b.submit('stranger',{postId:'AbCd1234567890EfGhI2',content:'환불 계좌: 신한은행 123456789 송다른'});
    assert.deepEqual((await b.api('member',{action:'lastRefundAccount',uid:'stranger'})).account,structured);
    assert.equal((await b.api('stranger',{action:'lastRefundAccount',targetUid:'member'})).account.holder,'송다른');
    assert.equal((await b.api('admin',{action:'lastRefundAccount',uid:'member'})).account,null);
    assert.deepEqual(b.queries.map(q=>q.uid),['admin']);
    assert(!JSON.stringify(b.notices).includes(structured.number));
});
test('structured account must match single private text line and legacy parser rejects ambiguous entries',()=>{
    const v={bank:'농협',number:'00123456',holder:'김회원'};
    assert.deepEqual(verifiedRefundAccount('환불 계좌: 농협 00123456 김회원',v),v);
    assert.equal(verifiedRefundAccount('환불 계좌: 농협 11123456 김회원',v),null);
    assert.equal(verifiedRefundAccount('환불 계좌: 농협 00123456 김회원\n환불 계좌: 농협 00223456 김회원',v),null);
    assert.deepEqual(readPriorRefundAccount('환불 계좌: 농협 / 0012-3456 / 김회원'),v);
    assert.equal(readPriorRefundAccount('환불 계좌: 농협 00123456 혹은 01123456 김회원'),null);
    assert.equal(readPriorRefundAccount('연락처: 01012345678\n환불 계좌: 미등록'),null);
});


test('last account uses an owner-verified pointer; deleting a post or a foreign pointer falls back safely',async()=>{
    const b=backend();
    const second='AbCd1234567890EfGhI1';
    await b.submit('member');
    await b.submit('member',{postId:second,content:'환불 계좌: 새 은행 00123456987 박회원'});
    await b.submit('member',{postId:'AbCd1234567890EfGhI2',content:'계좌 없는 취소 요청'});
    assert.equal(b.data.get('pointers/member').postId,second);
    assert.equal((await b.api('member',{action:'lastRefundAccount'})).account.number,'00123456987');
    assert.deepEqual(b.queries,[]);
    await b.api('member',{action:'deleteRefundPost',postId:second});
    assert.equal((await b.api('member',{action:'lastRefundAccount'})).account.number,'12345678900');
    b.data.set('pointers/stranger',{postId});
    assert.equal((await b.api('stranger',{action:'lastRefundAccount'})).account,null);
    assert.deepEqual(b.queries.map(q=>q.uid),['member','stranger']);
});

test('only authorized administrators can retrieve page names and refund status without bank or body fields',async()=>{
    const b=backend();
    await b.submit();
    for(const uid of ['member','stranger'])
        await assert.rejects(b.api(uid,{action:'adminRefundRows',postIds:[postId]}),{code:'permission-denied'});
    assert.equal(b.queries.length,0);
    await assert.rejects(b.api('admin',{action:'adminRefundRows',postIds:Array(101).fill(postId)}),{code:'invalid-argument'});
    const r=await b.api('admin',{action:'adminRefundRows',postIds:[postId,postId,'AbCd1234567890EfGhIk']});
    assert.deepEqual(JSON.parse(JSON.stringify(r)),{rows:[{id:postId,author:'테스트예약자',completed:false}]});
    assert.deepEqual(Array.from(b.queries[0].fields),['author','refundCompleted','center']);
    assert.equal(b.data.get('posts/'+postId).author,'회원');
    assert.equal((await b.open('admin')).refundCompleted,false);
    assert.equal('refundCompleted' in await b.open('member'),false);
});
test('administrator can mark and reopen a private refund request without deleting it or sending notices',async()=>{
    const b=backend();
    await b.submit();
    const request=(uid,completed,id=postId)=>b.api(uid,{action:'setRefundCompleted',postId:id,completed});
    const count=b.notices.length;
    await assert.rejects(request('member',true),{code:'permission-denied'});
    await assert.rejects(request('admin','true'),{code:'invalid-argument'});
    await assert.rejects(request('admin',true,'AbCd1234567890EfGhIk'),{code:'not-found'});
    assert.equal((await request('admin',true)).completed,true);
    const at=b.data.get('private/'+postId).refundCompletedAt;
    assert.equal(b.data.get('private/'+postId).refundCompletedBy,'admin');
    assert.equal((await b.open('admin')).refundCompleted,true);
    await request('admin',true);
    assert.equal(b.data.get('private/'+postId).refundCompletedAt,at);
    assert.equal((await request('admin',false)).completed,false);
    assert.equal(b.data.get('private/'+postId).refundReopenedBy,'admin');
    assert.equal(b.data.get('private/'+postId).refundCompletedAt,at);
    assert.equal((await b.open('admin')).content,secret);
    assert.equal('refundCompleted' in b.data.get('posts/'+postId),false);
    assert.equal(b.notices.length,count);
});

test('administrator list passes the author as plain text to the action button and discards stale responses',async()=>{
    const author={textContent:'회원',dataset:{}};
    const badge={textContent:'',hidden:true};
    const card={isConnected:true,querySelector:key=>key.includes('author')?author:badge};
    const list={contains:node=>node===card};
    let resolve;
    const context={boardLoadSeq:1,auth:{currentUser:{uid:'admin'}},isAdmin:true,
        setBoardAuthorTrigger:(node,id,label)=>{assert.equal(id,postId);node.textContent=label;},
        bookingRefundPost:async()=>new Promise(r=>{resolve=r;})};
    const fill=vm.runInNewContext(slice(board,'const refundStatusSaving','// ===== renderOnePost =====')+'\nfillAdminRefundRows',context);
    const cards=new Map([[postId,card]]);
    const stale=fill(list,1,cards);
    context.auth.currentUser={uid:'member'};
    resolve({rows:[{id:postId,author:'보이면 안 되는 이름',completed:true}]});
    await stale;
    assert.equal(author.textContent,'회원');
    assert.equal(badge.hidden,true);
    context.auth.currentUser={uid:'admin'};
    const current=fill(list,1,cards);
    resolve({rows:[{id:postId,author:'<이름>',completed:true}]});
    await current;
    assert.equal(author.textContent,'<이름>');
    assert.equal(badge.textContent,'환불 완료');
});
test('refund detail shows the admin-only control and updates its label after saving',async()=>{
    const elements=new Map(['refundAdminControls','refundAdminAction','refundAdminState','refundAdminFeedback'].map(id=>[id,{}]));
    const post={privateRefund:true,canCopyRefund:true,refundCompleted:false};
    const api=[];
    const c={document:{getElementById:id=>elements.get(id)},auth:{currentUser:{uid:'admin'}},isAdmin:true,
        currPostId:postId,currPost:post,confirm:()=>true,loadPosts:()=>{},
        bookingRefundPost:async(action,data)=>{api.push([action,data.postId,data.completed]);return {completed:data.completed};}};
    const render=vm.runInNewContext(slice(board,'const refundStatusSaving','// ===== renderOnePost =====')+'\nrenderRefundAdminControls',c);
    const button=elements.get('refundAdminAction'), badge=elements.get('refundAdminState');
    render(postId,post);
    assert.equal(button.textContent,'환불 완료로 표시');
    await button.onclick();
    assert.deepEqual(api,[['setRefundCompleted',postId,true]]);
    assert.equal(badge.textContent,'환불 완료');
    assert.equal(button.textContent,'처리 대기로 되돌리기');
    await button.onclick();
    assert.equal(badge.textContent,'처리 대기');
    c.isAdmin=false;
    render(postId,post);
    assert.equal(elements.get('refundAdminControls').hidden,true);
    assert.equal(button.onclick,null);
});
