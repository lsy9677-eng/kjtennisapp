import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {handleBoardAuthor} from '../functions/board-author.js';

const doc=(name,data)=>({name,fields:Object.fromEntries(Object.entries(data).map(([k,v])=>[k,typeof v==='boolean'?{booleanValue:v}:{stringValue:v}]))});
const url='https://tenniskj-app.pages.dev/board-author';
const env={FIREBASE_PRIVATE_KEY:'local synthetic signing key'};
function setup(){
    const store=new Map();
    const reads=[];
    const row=(name,data)=>doc(name,{uid:'member',center:'국제',date:'2026-12-13',court:'2',time:'10:00',status:'BOOKED',...data});
    store.set('users/admin',doc('admin',{isAdmin:true}));
    store.set('users/member',doc('member',{phone:'010-0000-0000'}));
    const fake={
        viewerIdentity:async t=>['admin','member','guest'].includes(t)?t:null,
        firestoreToken:async()=>'fake',
        storeFor:()=>({
            get:async (c,id,fields)=>{reads.push([c,id,fields]);return store.get(c+'/'+id);},
            reservations:async (owner,field)=>{
                assert.equal(owner,'member');
                return field==='uid'?[row('a',{}),row('foreign',{center:'원도심'}),row('wrong',{ownerId:'other'})]:
                    [row('a',{}),row('b',{uid:'',ownerId:'member',date:'2026-11-30',status:'CANCELED'})];
            }
        })
    };
    const req=(token,body,site=url)=>handleBoardAuthor(new Request(site,{method:'POST',
        headers:token?{Authorization:'Bearer '+token}:{},body:JSON.stringify(body)}),env,fake);
    return {store,reads,req};
}
test('private refund actions require admin and use the private UID, never phone/name in the public stub',async()=>{
    const {store,reads,req}=setup();
    store.set('posts/post1',doc('post1',{privateRefund:true,uid:'other',author:'unverified'}));
    store.set('_privateRefundPosts/post1',doc('post1',{uid:'member',content:'not returned'}));
    assert.equal((await req(null,{action:'contact',postId:'post1'})).status,401);
    assert.equal((await req('member',{action:'contact',postId:'post1'})).status,403);
    assert.equal((await req('guest',{action:'history',postId:'post1'})).status,403);
    assert.equal(reads.some(([section])=>section==='_privateRefundPosts'),false);
    assert.deepEqual(await (await req('admin',{action:'contact',postId:'post1'})).json(),{phone:'01000000000',name:''});
    const history=await (await req('admin',{action:'history',postId:'post1'})).json();
    assert.deepEqual(history,{rows:[
        {date:'2026-12-13',court:'2',time:'10:00',status:'BOOKED'},
        {date:'2026-11-30',court:'2',time:'10:00',status:'CANCELED'}
    ],limited:false});
    assert.deepEqual(reads.find(([section])=>section==='_privateRefundPosts')[2],['uid','center']);
});
test('unsigned ordinary and copied proofs cannot disclose a member; signed new post can',async()=>{
    const {store,req}=setup();
    const {id,proof}=await (await req('member',{action:'stamp',postId:'legacy'})).json();
    assert.notEqual(id,'legacy');
    store.set('posts/legacy',doc('legacy',{uid:'member',author:'same name',contactProof:proof}));
    assert.deepEqual(await (await req('admin',{action:'contact',postId:'legacy'})).json(),{unlinked:true});
    store.set('posts/'+id,doc(id,{uid:'another',contactProof:proof}));
    assert.deepEqual(await (await req('admin',{action:'contact',postId:id})).json(),{phone:'01000000000',name:''});
    assert.equal((await req('admin',{action:'contact',postId:id},'https://other.example/board-author')).status,403);
});
test('board preview author buttons stop title navigation, are admin-only, and contact uses explicit native links',async()=>{
    const source=readFileSync(new URL('../js/board.js',import.meta.url),'utf8');
    const section=source.slice(source.indexOf('let boardAuthorRequest='),source.indexOf('// ===== showPost ====='));
    const node=()=>({textContent:'',dataset:{},children:[],replaceChildren(){this.children=[];},appendChild(el){this.children.push(el);},
        focus(){this.focused=true;},setAttribute(key,value){this[key]=value;},removeAttribute(key){delete this[key];},close(){this.open=false;},showModal(){this.open=true;}});
    const ids=Object.fromEntries(['boardAuthorMenu','boardAuthorSms','boardAuthorCall','boardAuthorHistory','boardAuthorRows',
        'boardAuthorContactStatus','boardAuthorTitle','boardAuthorClose','boardAuthorBack','boardAuthorContext',
        'boardAuthorContent','boardAuthorContact','boardAuthorHistoryPanel','boardAuthorUpcoming','boardAuthorPast'].map(id=>[id,node()]));
    const context=vm.createContext({auth:{currentUser:{uid:'manager',getIdToken:async()=>'fake'}},currentUser:{uid:'manager'},isAdmin:false,
        APP_ENV:{isDevelopment:false},AbortSignal,document:{getElementById:id=>ids[id],createElement:node},
        fetch:async(_url,request)=>({ok:true,json:async()=>JSON.parse(request.body).action==='contact'?{phone:'01000000000'}:{rows:[{date:'2099-12-13',court:'2',time:'10',status:'BOOKED'},{date:'2099-12-13',court:'4',time:'9',status:'PENDING'},{date:'2020-01-01',court:'3',time:'19',status:'BOOKED'}]}})});
    vm.runInContext(section,context);
    const trigger=node();
    context.setBoardAuthorTrigger(trigger,'post','가상회원');
    assert.equal(trigger.children.length,0);
    context.isAdmin=true;
    context.setBoardAuthorTrigger(trigger,'post','가상회원');
    let prevented=false;
    trigger.children[0].onclick({stopPropagation(){prevented=true;}});
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(prevented,true);
    assert.equal(ids.boardAuthorMenu.open,true);
    assert.equal(ids.boardAuthorSms.href,'sms:01000000000');
    assert.equal(ids.boardAuthorCall.href,'tel:01000000000');
    ids.boardAuthorHistory.onclick();
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(ids.boardAuthorHistoryPanel.hidden,false);
    assert.equal(ids.boardAuthorContact.hidden,true);
    assert.equal(ids.boardAuthorRows.children.length,1);
    const upcoming=ids.boardAuthorRows.children[0];
    assert.match(upcoming.children[0].textContent,/2099-12-13/);
    assert.equal(upcoming.children[1].children[0].textContent,'4코트 · 09:00–10:00');
    assert.equal(upcoming.children[2].children[1].textContent,'예약 확정');
    ids.boardAuthorPast.onclick();
    const past=ids.boardAuthorRows.children[0];
    assert.match(past.children[0].textContent,/2020-01-01/);
    assert.equal(past.children[1].children[1].textContent,'이용 완료');
    ids.boardAuthorBack.onclick();
    assert.equal(ids.boardAuthorContact.hidden,false);
    assert.equal(ids.boardAuthorHistoryPanel.hidden,true);
    ids.boardAuthorClose.onclick();
    assert.equal(ids.boardAuthorMenu.open,false);
    context.resetBoardAuthorMenu();
    assert.equal(ids.boardAuthorSms.href,undefined);
    assert.equal(ids.boardAuthorRows.children.length,0);
});

test('comment composer shows contact shortcuts only to admin and discards an obsolete post or account response',async()=>{
    const source=readFileSync(new URL('../js/board.js',import.meta.url),'utf8');
    const page=readFileSync(new URL('../index.html',import.meta.url),'utf8');
    assert.match(page,/<section id="boardCommentContact"[^>]* hidden>/);
    assert.match(page,/id==='modalView'[^\n]+clearBoardCommentContact\(\)/);
    const ids=Object.fromEntries(['boardCommentContact','boardCommentContactActions','boardCommentContactStatus',
        'boardCommentContactRetry','boardCommentSms','boardCommentCall'].map(id=>[id,{hidden:true,removeAttribute(key){delete this[key];}}]));
    const requests=[];
    const context=vm.createContext({auth:{currentUser:{uid:'manager'}},isAdmin:false,currPostId:'first',
        document:{getElementById:id=>ids[id]},
        canUseBoardAuthorMenu:()=>context.isAdmin,
        requestBoardAuthor:(action,id)=>new Promise(resolve=>requests.push({action,id,resolve}))
    });
    vm.runInContext(source.slice(source.indexOf('let boardCommentContactSeq='),source.indexOf('// ===== showPost =====')),context);
    await context.showBoardCommentContact('first');
    assert.equal(ids.boardCommentContact.hidden,true);
    assert.equal(requests.length,0);
    context.isAdmin=true;
    const first=context.showBoardCommentContact('first');
    context.currPostId='second';
    const second=context.showBoardCommentContact('second');
    requests[0].resolve({phone:'01000000000'});
    await first;
    assert.equal(ids.boardCommentSms.href,undefined);
    assert.deepEqual(requests.map(({action,id})=>[action,id]),[['contact','first'],['contact','second']]);
    requests[1].resolve({phone:'01011111111'});
    await second;
    assert.equal(ids.boardCommentContactActions.hidden,false);
    assert.equal(ids.boardCommentSms.href,'sms:01011111111');
    assert.equal(ids.boardCommentCall.href,'tel:01011111111');
    context.isAdmin=false;
    let blocked=false;
    ids.boardCommentCall.onclick({preventDefault(){blocked=true;}});
    assert.equal(blocked,true);
    context.clearBoardCommentContact();
    assert.equal(ids.boardCommentContact.hidden,true);
    assert.equal(ids.boardCommentSms.href,undefined);
});

test('manual notification only queues after an admin confirms verified recipient and content',async()=>{
    const source=readFileSync(new URL('../js/utils.js',import.meta.url),'utf8');
    const buildSlotLockId=vm.runInNewContext(source.match(/function buildSlotLockId\([^]*?\n\}/)[0]+'\nbuildSlotLockId');
    const realSlotId=buildSlotLockId('국제','2026-12-11',7,12);
    assert.equal(realSlotId,'국제_2026-12-11_7_12');
    const data=new Map([
        ['users/admin',doc('admin',{isAdmin:true})],
        ['users/secondAdmin',doc('secondAdmin',{isAdmin:true})],
        ['_bookingNoticeControl/settings',doc('settings',{member:true})],
        ['users/member',doc('member',{name:'가상 회원',phone:'010-0000-0000'})],
        ['users/other',doc('other',{name:'다른 회원'})],
        ['reservations/'+realSlotId,doc(realSlotId,{uid:'member',center:'국제',status:'PENDING'})],
        ['posts/post1',doc('post1',{privateRefund:true,uid:'other'})],
        ['_privateRefundPosts/post1',doc('post1',{uid:'member'})],
        ['recurring/demo',doc('demo',{center:'국제',name:'가상 회원',phone:'010-0000-0000'})]
    ]);
    const commits=[];
    let matches=[doc('projects/test/databases/(default)/documents/users/member',{name:'가상 회원',phone:'01000000000'})];
    const get=async(c,id)=>data.get(c+'/'+id);
    let registered=true, serviceReady=true;
    const store={get,activeMemberDevices:async()=>registered,memberCandidates:async()=>matches,withTransaction:async apply=>apply(store,async writes=>{
        commits.push(writes);
        for(const {update} of writes){
            const path=update.name.split('/documents/')[1];
            data.set(path,{name:update.name,fields:update.fields});
        }
    })};
    const deps={viewerIdentity:async t=>t,firestoreToken:async()=>'',storeFor:()=>store,pushServiceReady:async()=>serviceReady};
    const req=(u,body)=>handleBoardAuthor(new Request(url,{method:'POST',headers:{Authorization:'Bearer '+u},body:JSON.stringify(body)}),env,deps);
    const previewIn={action:'manualPreview',scope:'reservations',refId:realSlotId};
    for(const refId of ['../users/member','국제%2F다른문서','국제\\다른문서','..']){
        assert.equal((await req('admin',{...previewIn,refId})).status,400);
    }
    assert.equal((await req('member',previewIn)).status,403);
    const preview=await (await req('admin',previewIn)).json();
    assert.equal(preview.name,'가상 회원');
    assert.equal(commits.length,0);
    const text='테스트 안내 문구';
    const input={...previewIn,action:'manualSend',at:preview.at,ticket:preview.ticket,nonce:'a'.repeat(32),message:text};
    assert.equal((await req('member',input)).status,403);
    assert.equal((await req('admin',{...input,message:'  '})).status,400);
    assert.equal((await req('admin',{...input,scope:'post',refId:'post1'})).status,409);
    data.set('reservations/'+realSlotId,doc(realSlotId,{uid:'other',center:'국제',status:'PENDING'}));
    assert.equal((await req('admin',input)).status,409);
    data.set('reservations/'+realSlotId,doc(realSlotId,{uid:'member',center:'국제',status:'PENDING'}));
    assert.deepEqual(await (await req('admin',input)).json(),{saved:true,delivery:'queued'});
    assert.deepEqual(await (await req('admin',input)).json(),{saved:true,delivery:'queued'});
    assert.equal(commits.length,1);
    const [inbox,budget,journal,outbox]=commits[0];
    assert.match(journal.update.name,/\/_bookingManualNoticeAdmins\/admin$/);
    assert.match(inbox.update.name,/\/_bookingNoticeUsers\/member\/inbox\/[a-f0-9]{64}$/);
    assert.equal(inbox.update.fields.body.stringValue,text);
    assert.equal(inbox.update.fields.role.stringValue,'member');
    assert.match(outbox.update.name,/\/_bookingNoticeOutbox\/[a-f0-9]{64}$/);
    assert.doesNotMatch(JSON.stringify(outbox),new RegExp(text));
    assert.equal(budget.update.fields.count.integerValue,'1');
    assert.equal((await req('member',{action:'manualSent'})).status,403);
    assert.deepEqual(await (await req('secondAdmin',{action:'manualSent'})).json(),{entries:[]});
    const jobId=outbox.update.name.split('/').pop();
    data.set('_bookingNoticeOutbox/'+jobId,doc(jobId,{state:'finished',delivery:'accepted'}));
    const history=(await (await req('admin',{action:'manualSent'})).json()).entries;
    assert.deepEqual(history.map(n=>[n.name,n.body,n.delivery]),[['가상 회원',text,'accepted']]);
    assert.equal((await req('member',{action:'manualDeleteSent',ids:[jobId]})).status,403);
    assert.equal((await req('admin',{action:'manualDeleteSent',ids:['wrong']})).status,400);
    assert.deepEqual(await (await req('secondAdmin',{action:'manualDeleteSent',ids:[jobId]})).json(),{removed:0});
    assert.deepEqual(await (await req('admin',{action:'manualDeleteSent',ids:[jobId,jobId]})).json(),{removed:1});
    assert.deepEqual(await (await req('admin',{action:'manualSent'})).json(),{entries:[]});
    assert.equal(commits.at(-1).length,1);
    assert.match(commits.at(-1)[0].update.name,/\/_bookingManualNoticeAdmins\/admin$/);
    assert.doesNotMatch(JSON.stringify(commits.at(-1)),/테스트 안내 문구/);
    assert.equal(data.get('_bookingNoticeUsers/member/inbox/'+jobId).fields.body.stringValue,text);
    assert.equal(data.get('_bookingNoticeOutbox/'+jobId).fields.delivery.stringValue,'accepted');
    // Even if the recipient independently deletes their copy, an older request retry does not send again.
    data.delete('_bookingNoticeUsers/member/inbox/'+jobId);
    const beforeRetry=commits.length;
    assert.deepEqual(await (await req('admin',input)).json(),{saved:true,delivery:'unknown'});
    assert.equal(commits.length,beforeRetry);

    const ref={action:'manualPreview',scope:'recurring',refId:'demo'};
    assert.equal((await (await req('admin',ref)).json()).name,'가상 회원');
    matches.push(doc('projects/test/databases/(default)/documents/users/different',{name:'가상 회원',phone:'01000000000'}));
    assert.deepEqual(await (await req('admin',ref)).json(),{unlinked:true});
    const postRef={action:'manualPreview',scope:'post',refId:'post1'};
    assert.equal((await (await req('admin',postRef)).json()).name,'가상 회원');
    registered=false;
    assert.deepEqual(await (await req('admin',{...input,nonce:'1'.repeat(32)})).json(),{saved:true,delivery:'inbox_no_device'});
    assert.equal(commits.at(-1).some(w=>w.update.name.includes('_bookingNoticeOutbox')),false);
    data.set('_bookingNoticeControl/settings',doc('settings',{member:false}));
    assert.deepEqual(await (await req('admin',{...input,nonce:'2'.repeat(32)})).json(),{saved:true,delivery:'inbox_member_off'});
    serviceReady=false;
    assert.deepEqual(await (await req('admin',{...input,nonce:'3'.repeat(32)})).json(),{saved:true,delivery:'inbox_service_off'});
    assert.equal((await req('admin',{...input,nonce:'4'.repeat(32)})).status,200);
    assert.equal((await req('admin',{...input,nonce:'9'.repeat(32)})).status,429);
});
test('composer previews recipient before enabling send; choosing SMS does not queue an app notice',async()=>{
    const source=readFileSync(new URL('../js/board.js',import.meta.url),'utf8');
    const index=readFileSync(new URL('../index.html',import.meta.url),'utf8');
    const el=()=>({disabled:true,value:'',hidden:true,removeAttribute(k){delete this[k];},showModal(){this.open=true;},close(){this.open=false;}});
    const ids=Object.fromEntries(['','Recipient','Message','Status','Send','Sms','Close'].map(s=>['manualMemberNotice'+s,el()]));
    const requests=[];
    const context=vm.createContext({crypto,AbortSignal,navigator:{userAgent:'Android'},document:{getElementById:id=>ids[id]},
        auth:{currentUser:{uid:'admin',getIdToken:async()=>'token'}},canUseBoardAuthorMenu:()=>true,APP_ENV:{isDevelopment:false},
        fetch:async (url,options)=>{
            const data=JSON.parse(options.body);requests.push(data);
            return {ok:true,json:async()=>data.action==='manualPreview'?{name:'가상 회원',at:42,ticket:'proof'}:{saved:true}};
        }
    });
    vm.runInContext(source.slice(source.indexOf('let manualSentSeq='),source.indexOf('let boardCommentContactSeq=')),context);
    await context.openManualMemberNotice('reservations','r1',{smsPhone:'01011111111',smsMessage:'문자 테스트',message:'앱 알림 테스트'});
    assert.deepEqual(requests.map(r=>r.action),['manualPreview']);
    assert.equal(ids.manualMemberNoticeRecipient.textContent,'가상 회원님');
    assert.match(ids.manualMemberNoticeSms.href,/^sms:01011111111\?/);
    assert.equal(ids.manualMemberNoticeSend.disabled,false);
    await ids.manualMemberNoticeSend.onclick();
    assert.deepEqual(requests.map(r=>r.action),['manualPreview','manualSend']);
    assert.equal(requests[1].message,'앱 알림 테스트');
    assert.equal(ids.manualMemberNoticeSend.hidden,true);
    assert.match(ids.manualMemberNoticeStatus.textContent,/회원 알림함에 저장/);
    assert.match(index,/id="manualSentNoticeDialog"/);
    assert.match(index,/data-res-manual-notice/);
    assert.match(index,/id="boardCommentNotice"/);
    assert.match(index,/id="boardAuthorNotice"/);
});

test('scoped manager cannot contact or read a private refund outside assigned venues',async()=>{
    const {store,req}=setup();
    store.set('users/admin',{name:'admin',fields:{isAdmin:{booleanValue:true},managedCenters:{arrayValue:{values:[{stringValue:'능동'},{stringValue:'동부'}]}}}});
    store.set('posts/post1',doc('post1',{privateRefund:true}));
    store.set('_privateRefundPosts/post1',doc('post1',{uid:'member',center:'국제'}));
    assert.equal((await req('admin',{action:'contact',postId:'post1'})).status,403);
    assert.equal((await req('admin',{action:'history',postId:'post1'})).status,403);
    store.set('_privateRefundPosts/post1',doc('post1',{uid:'member',center:'동부'}));
    assert.equal((await req('admin',{action:'contact',postId:'post1'})).status,200);
    assert.deepEqual(await (await req('admin',{action:'history',postId:'post1'})).json(),{rows:[],limited:false});
});
