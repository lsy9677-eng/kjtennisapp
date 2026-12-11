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
    assert.deepEqual(reads.find(([section])=>section==='_privateRefundPosts')[2],['uid']);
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
    const node=()=>({textContent:'',children:[],replaceChildren(){this.children=[];},appendChild(el){this.children.push(el);},
        setAttribute(){},removeAttribute(key){delete this[key];},close(){this.open=false;},showModal(){this.open=true;}});
    const ids=Object.fromEntries(['boardAuthorMenu','boardAuthorSms','boardAuthorCall','boardAuthorHistory','boardAuthorRows',
        'boardAuthorContactStatus','boardAuthorTitle'].map(id=>[id,node()]));
    const context=vm.createContext({auth:{currentUser:{uid:'manager',getIdToken:async()=>'fake'}},currentUser:{uid:'manager'},isAdmin:false,
        APP_ENV:{isDevelopment:false},AbortSignal,document:{getElementById:id=>ids[id],createElement:node},
        fetch:async(_url,request)=>({ok:true,json:async()=>JSON.parse(request.body).action==='contact'?{phone:'01000000000'}:{rows:[{date:'2026-12-13',court:'2',time:'10:00',status:'BOOKED'}]}})});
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
    await ids.boardAuthorHistory.onclick();
    assert.match(ids.boardAuthorRows.children[0].textContent,/2026-12-13.*예약 확정/);
    context.resetBoardAuthorMenu();
    assert.equal(ids.boardAuthorSms.href,undefined);
    assert.equal(ids.boardAuthorRows.children.length,0);
});
