import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const board=read('js/board.js'),push=read('js/booking-push.js');
const postId='MockRefundPost000001';
const fixtureAccount='가상은행 999000112233 다른 예금주';
const url='https://tenniskj-app.pages.dev/#refund-post='+postId;
const delay=()=>new Promise(resolve=>setImmediate(resolve));
function prepareBoard(){
    const field=v=>({value:v,style:{},files:[]});
    const elements={pstCat:field('취소/환불'),pstTitle:field('취소 제목'),pstAuthor:field('회원'),
        pstContent:field('[취소 대상]\nsynthetic\n------------------\n환불 계좌: '+fixtureAccount),
        pstPwd:field(''),chkNotice:field(''),pstNoticeOrder:field('10'),pstFile:field('')};
    const events=[], btn={innerText:'등록'};
    const c={document:{getElementById:id=>elements[id],querySelector:()=>btn},navigator:{userAgent:'Android'},
        bookingRefundPost:async(action,data)=>{events.push([action,data.postId,data]);return {saved:true,queued:true};},
        currentBoardFilter:'all',editTargetId:null,auth:{currentUser:{uid:'member'}},currentUser:{uid:'member',name:'가상 예약자'},
        currentCenter:'국제',CENTERS:{국제:{name:'국제테니스장',courts:8}},isAdmin:false,isPublicCenter:center=>center==='국제',canManageVenue:()=>false,APP_ENV:{isDevelopment:true},db:{collection:()=>({doc:()=>({id:postId})})},
        confirm:()=>true,alert:message=>events.push(['alert',message]),
        getAdminPhoneNumber:async()=> '010-1234-5678',devEffect:(_,uri)=>events.push(['sms',uri]),
        closeModal:id=>events.push(['close',id]),loadPosts:()=>{},window:{},console};
    vm.createContext(c);vm.runInContext(board,c);
    vm.runInContext("privateRefundSmsDraft={uid:'member',slots:[{date:'2099-01-05',court:2,time:8},{date:'2099-01-05',court:2,time:9},{date:'2099-01-05',court:1,time:11}],detailsSection:'[취소 대상]\\nsynthetic\\n------------------'};",c);
    return {c,events,elements};
}
test('after successful private post save, manual SMS contains grouped booking details and opaque link, never its body or account',async()=>{
    const {c,events}=prepareBoard();await c.savePost();
    assert.deepEqual(events[0].slice(0,2),['saveRefundPost',postId]);
    const sms=decodeURIComponent(events.find(e=>e[0]==='sms')[1]);
    assert.match(sms,/가상 예약자/);
    assert.match(sms,/2099-01-05 1코트 11:00~12:00/);
    assert.match(sms,/2099-01-05 2코트 08:00~10:00/);
    assert.ok(sms.endsWith(url));
    assert.doesNotMatch(sms,/999000112233|다른 예금주|synthetic/);
});
test('edited free text is not copied and structured booking details survive an unrelated edit',async()=>{
    const {c,events,elements}=prepareBoard();
    elements.pstContent.value='메모:\n'+fixtureAccount;
    await c.savePost();
    const preview=decodeURIComponent(events.find(e=>e[0]==='sms')[1]);
    assert.match(preview,/2099-01-05 1코트 11:00~12:00/);
    assert.doesNotMatch(preview,/999000112233|다른 예금주/);
    c.getAdminPhoneNumber=async()=> '010-0000-0000';
    await c.savePost();
    assert.equal(events.filter(e=>e[0]==='sms').length,1);
});
test('server schedule is preferred and manual post text is parsed only in the bounded schedule section',async()=>{
    const {c,events,elements}=prepareBoard();
    vm.runInContext("privateRefundSmsDraft=null;",c);
    elements.pstContent.value='- 2099-05-01 3코트 8:00\n[취소 대상]\n- 2099-06-01 4코트 9:00 (환불예정: 800원)\n- 2099-05-01 2코트 8:00 '+fixtureAccount+'\n------------------\n환불 계좌: '+fixtureAccount;
    await c.savePost();
    const manual=decodeURIComponent(events.find(e=>e[0]==='sms')[1]);
    assert.match(manual,/2099-06-01 4코트 09:00~10:00/);
    assert.doesNotMatch(manual,/999000112233|2099-05-01|800원/);
    events.length=0;
    elements.pstContent.value='본문';
    c.bookingRefundPost=async()=>({saved:true,queued:true,slots:[{date:'2099-08-01',court:5,time:18}]});
    await c.savePost();
    assert.match(decodeURIComponent(events.find(e=>e[0]==='sms')[1]),/2099-08-01 5코트 18:00/);
});
test('structured account is sent privately only when its exact marked line remains in the request',async()=>{
    const {c,events,elements}=prepareBoard();
    vm.runInContext(`privateRefundSmsDraft.account={text:'${fixtureAccount}',fields:{bank:'가상은행',number:'999000112233',holder:'다른 예금주'}};`,c);
    await c.savePost();
    assert.equal(events[0][2].refundAccount.number,'999000112233');
    events.length=0;elements.pstContent.value='환불 계좌: 가상은행 222000000000 다른 예금주';
    vm.runInContext(`privateRefundSmsDraft={uid:'member',account:{text:'${fixtureAccount}',fields:{}}};`,c);
    await c.savePost();
    assert.equal('refundAccount' in events[0][2],false);
});
function browser({user=null,allow=false,saved=new Map(),address=url}={}){
    const handlers={},elements={},events=[];
    const el=id=>elements[id]??={open:false,hidden:false,style:{},
        close(){this.open=false;},showModal(){this.open=true;},classList:{toggle(){}}};
    const c={URL,AbortSignal,setTimeout,APP_ENV:{mode:'production'},location:new URL(address),
        document:{getElementById:el,querySelectorAll:()=>[]},
        navigator:{serviceWorker:{addEventListener(){}}},currentUser:user?{uid:user}:null,isAdmin:user==='admin',
        sessionStorage:{getItem:k=>saved.get(k),setItem:(k,v)=>saved.set(k,v),removeItem:k=>saved.delete(k)},
        history:{replaceState(_s,_t,newUrl){c.location=new URL(newUrl);}},
        openModal:id=>events.push(['modal',id]),closeModal:id=>events.push(['close',id]),
        currentBoardFilter:'all',currPost:null,currPostId:null,
        goTab:tab=>events.push(['tab',tab]),showPost:(id,post)=>{events.push(['post',id]);c.currPostId=id;c.currPost=post;},
        addEventListener:(name,fn)=>{handlers[name]=fn;},
        auth:{currentUser:null,onAuthStateChanged:fn=>{handlers.auth=fn;}},
        fetch:async(_,opts)=>{
            const {action,postId}=JSON.parse(opts.body).data;events.push(['fetch',action,postId]);
            if(action!=='refundPost')return {ok:false,json:async()=>({error:{message:'stub'}})};
            if(!allow)return {ok:false,json:async()=>({error:{message:'not found'}})};
            return {ok:true,json:async()=>({result:{privateRefund:true,canCopyRefund:true,content:fixtureAccount}})};
        }
    };
    c.window=c;vm.createContext(c);vm.runInContext(push,c);handlers.DOMContentLoaded();
    const login=uid=>{c.auth.currentUser=uid?{uid,getIdToken:async()=>uid}:null;handlers.auth(c.auth.currentUser);};
    return {c,login,events,el,handlers};
}
test('cold SMS link waits for login and survives the login redirect; admin opens only the requested post',async()=>{
    const saved=new Map();
    const guest=browser({saved});guest.login(null);
    assert.deepEqual(guest.events,[['modal','modalLogin']]);assert.equal(guest.c.location.hash,'');
    const admin=browser({saved,address:'https://tenniskj-app.pages.dev/',user:'admin',allow:true});
    admin.login('admin');await delay();
    assert.deepEqual(admin.events.filter(e=>e[0]==='post'),[['post',postId]]);
    assert.equal(admin.c.currentBoardFilter,'취소/환불');
    assert.equal(saved.size,0);
    admin.el('vContent').textContent=fixtureAccount;
    admin.login(null);
    assert.equal(admin.el('vContent').textContent,'');
    assert.equal(admin.c.currPost,null);
});
test('wrong account cannot read private post and warm hash routing makes a fresh authorized request',async()=>{
    const wrong=browser({user:'other'});wrong.login('other');await delay();
    assert.equal(wrong.events.some(e=>e[0]==='post'),false);
    assert.match(wrong.el('bookingNoticeDetailBody').textContent,/관리자 계정/);
    wrong.c.location=new URL(url);wrong.handlers.hashchange();await delay();
    assert.equal(wrong.events.filter(e=>e[1]==='refundPost').length,2);
});
