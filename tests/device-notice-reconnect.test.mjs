import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const script=fs.readFileSync(new URL('../js/booking-push.js',import.meta.url),'utf8');
const host='https://tenniskj-app.pages.dev',key='kj-booking-push-device-v1';
function storage(){
    const data=new Map();
    return {getItem:k=>data.get(k)??null,setItem:(k,v)=>data.set(k,v),removeItem:k=>data.delete(k)};
}
async function harness({mobile=true,stored=null,adminView=false}={}){
    const win=new Map(), dom=new Map(), perm=new Map(), el=new Map(), requests=[], timers=new Set();
    const element=id=>{
        if(!el.has(id))el.set(id,{open:false,style:{},dataset:{},checked:false,value:'',
            showModal(){this.open=true;},close(){this.open=false;},replaceChildren(){}});
        return el.get(id);
    };
    const listen=(where)=>(id,cb)=>where.set(id,cb);
    const event=(type)=>({type});
    const user=uid=>({uid,getIdToken:async()=>uid});
    let failRegister=0,prompts=0,onAuth,sdkError,nextPermission,saveGate,failSave=false,onPush,token='opaque-token',deletedTokens=0;
    const interactions=[];
    let unread=0, detailRequests=0;
    const auth={currentUser:null,onAuthStateChanged(cb){onAuth=cb;}};
    const notification={permission:'denied',async requestPermission(){prompts++;interactions.push('permission');if(nextPermission)this.permission=nextPermission;return this.permission;}};
    const ls=stored||storage();const ms=()=>({getToken:async()=>{if(sdkError){const error=sdkError;sdkError=null;throw error;}return token;},onMessage(cb){onPush=cb;},deleteToken:async()=>{deletedTokens++;token='reconnected-token';}});
    ms.isSupported=async()=>true;
    const document={getElementById:element,visibilityState:'visible',referrer:'',
        addEventListener:listen(dom),head:{append(){throw Error('SDK should be stubbed');}}};
    const window={location:{origin:host},addEventListener:listen(win),Notification:notification,matchMedia:()=>({matches:mobile}),PushManager:{}};
    const navigator={userAgent:mobile?'Android':'Desktop Chrome',serviceWorker:{ready:Promise.resolve({}),register:async()=>({showNotification:async()=>{}}),addEventListener(){}},
        permissions:{query:async()=>({addEventListener:listen(perm)})}};
    const c={window,document,navigator,location:{href:host+'/'},history:{replaceState(){}},URL,AbortSignal,
        setTimeout(fn,wait){const t={fn,wait};timers.add(t);return t;},clearTimeout:t=>timers.delete(t),
        confirm:()=>true,APP_ENV:{mode:'production'},firebase:{messaging:ms},Notification:notification,auth,currentUser:null,isAdmin:false,currPost:null,
        localStorage:ls,sessionStorage:storage(),openModal(){},closeModal(){},
        fetch:async(_url,{body,headers})=>{
            const {data}=JSON.parse(body);interactions.push(data.action);requests.push({...data,who:headers.Authorization});
            const settings={member:false,admin:false,memberNote:'',adminNote:''};
            const quiet={enabled:false,start:'22:00',end:'07:00'};
            const responses={view:{ready:true,publicKey:'key',admin:adminView,settings,adminQuietHours:adminView?quiet:null},
                inbox:{entries:[],total:0,unread},inboxUnread:{unread},test:{accepted:true},detail:{title:'가예약 안내',body:'입금 안내',kind:'received',role:'member'},config:{...settings,...data},saveAdminQuietHours:{adminQuietHours:{...quiet,...data}},
                saveInboxPolicy:{policy:{days:data.days,count:data.count}}};
            if(data.action==='detail'&&data.markRead===true){unread--;detailRequests++;}
            if(data.action==='config'&&saveGate)await saveGate;
            if(data.action==='config'&&failSave)return {ok:false,json:async()=>({error:{status:'PERMISSION_DENIED',message:'관리자 권한이 필요해요.'}})};
            if(data.action==='register'&&failRegister-- >0)throw Error('temporary error');
            return {ok:true,json:async()=>({result:responses[data.action]??{registered:true}})};
        }};
    vm.createContext(c);vm.runInContext(script,c);
    c.openBookingPush=window.openBookingPush;
    win.get('DOMContentLoaded')();
    await settle();
    return {ls,element,notification,requests,document,timers,interactions,allowNextPrompt(){nextPermission='granted';},get prompts(){return prompts;},
        get detailRequests(){return detailRequests;},setUnread:count=>{unread=count;},
        auth(uid,admin=true){
            c.isAdmin=admin;c.currentUser=uid?{uid}:null;auth.currentUser=uid?user(uid):null;onAuth(auth.currentUser);
        },
        holdSave(){let resolve;saveGate=new Promise(r=>{resolve=r;});return resolve;},
        rejectSave(){failSave=true;},
        failNext(){failRegister=1;}, blockSDK(){sdkError=Object.assign(Error('Messaging: permission-blocked'),{code:'messaging/permission-blocked'});},
        open:window.openBookingPush,
        setSwitch:checked=>element('bookingPushDevice').onchange({currentTarget:Object.assign(element('bookingPushDevice'),{checked})}),
        fire:(type,from='window')=>({window:win,document:dom,permission:perm})[from].get(type)?.(event(type)),
        pulse:payload=>onPush?.(payload),get deletedTokens(){return deletedTokens;},
        count:action=>requests.filter(r=>r.action===action).length};
}
const settle=async()=>{for(let n=0;n<6;n++)await new Promise(setImmediate);};

test('blocked permission stays blocked but remembers a deliberate choice; returning after system permission connects without relogin',async()=>{
    const h=await harness();
    h.auth('admin');await h.open();await h.setSwitch(true);
    assert.equal(h.prompts,0);
    assert.equal(h.count('register'),0);
    assert.match(h.element('bookingPushDeviceHelp').textContent,/알림 차단 중/);
    assert.equal(h.element('bookingPushTest').disabled,false);
    assert.match(h.element('bookingPushTest').textContent,/허용 방법/);
    assert.equal(h.ls.getItem(key+':opt-in:admin'),'1');
    h.notification.permission='granted';h.document.visibilityState='hidden';
    h.fire('change','permission');await settle();assert.equal(h.count('register'),0);
    h.document.visibilityState='visible';h.fire('visibilitychange','document');h.fire('pageshow');h.fire('focus');
    await settle();
    assert.equal(h.prompts,0);
    assert.equal(h.count('register'),1);
    assert.equal(h.element('bookingPushTest').disabled,false);
    assert.equal(JSON.parse(h.ls.getItem(key)).uid,'admin');
    assert.match(h.element('bookingPushStatus').textContent,/자동으로 연결/);
});
test('never registers a new account merely because the device browser already granted permission',async()=>{
    const h=await harness();
    h.notification.permission='granted';
    h.ls.setItem(key+':opt-in:former','1');
    h.auth('new-account');h.fire('focus');await settle();
    assert.equal(h.count('register'),0);
    assert.equal(h.prompts,0);
    h.auth('former');await settle();assert.equal(h.count('register'),1);
});
test('an explicit opt-out stays off on permission changes and focus',async()=>{
    const h=await harness();
    h.auth('admin');await h.open();await h.setSwitch(true);await h.setSwitch(false);
    assert.equal(h.ls.getItem(key+':opt-in:admin'),null);
    h.notification.permission='granted';h.fire('change','permission');h.fire('focus');await settle();
    assert.equal(h.count('register'),0);
    assert.equal(h.element('bookingPushDevice').checked,false);
});
test('the old subscription gets refreshed on login and transient registration can recover when network returns',async()=>{
    const h=await harness();
    h.notification.permission='granted';
    h.ls.setItem(key,JSON.stringify({uid:'person',token:'old-token'}));
    h.failNext();h.auth('person');await settle();
    assert.equal(h.count('register'),1);
    assert.equal(JSON.parse(h.ls.getItem(key)).token,'old-token');
    h.fire('online');await settle();
    assert.equal(h.count('register'),2);
    assert.equal(h.prompts,0);
    assert.equal(h.requests.find(r=>r.action==='unregister')?.token,'old-token');
    assert.equal(JSON.parse(h.ls.getItem(key)).token,'opaque-token');
});

test('device surfaces Firebase permission-blocked in Korean and connects after the user returns',async()=>{
    const h=await harness();
    h.auth('admin');await h.open();h.notification.permission='granted';h.blockSDK();await h.setSwitch(true);
    assert.equal(h.count('register'),0);
    assert.match(h.element('bookingPushDeviceHelp').textContent,/알림 차단 중/);
    assert.doesNotMatch(h.element('bookingPushStatus').textContent,/permission-blocked/);
    h.fire('focus');await settle();
    assert.equal(h.count('register'),1);
    assert.equal(h.element('bookingPushTest').disabled,false);
    assert.doesNotMatch(h.element('bookingPushDeviceHelp').textContent,/알림 차단 중/);
});

test('phone login opens one-tap permission for admin and member, before any push registration call',async()=>{
    for(const admin of [true,false]){
        const h=await harness();
        h.notification.permission='default';h.auth('first',admin);await settle();
        assert.equal(h.element('bookingPushWelcome').open,true);
        assert.equal(h.prompts,0);
        assert.equal(h.count('register'),0);
        h.allowNextPrompt();await h.element('bookingPushWelcomeOpen').onclick();await settle();
        assert.equal(h.element('bookingPushWelcome').open,false);
        assert.equal(h.element('bookingPushDialog').open,false);
        assert.equal(h.prompts,1);
        assert.deepEqual(h.interactions.filter(action=>action!=='inboxUnread').slice(0,3),['permission','view','register']);
        h.fire('focus'); h.fire('pageshow');await settle();
        assert.equal(h.count('register'),1);
    }
});
test('desktop administrator does not get the mobile onboarding popup',async()=>{
    const h=await harness({mobile:false});
    h.notification.permission='default';h.auth('desk');await settle();
    assert.equal(h.element('bookingPushWelcome').open,false);
    assert.equal(h.prompts,0);
});

test('remembering an attempted connection suppresses repeating the welcome across launches but still reconnects',async()=>{
    const first=await harness();
    first.auth('admin');await settle();
    assert.equal(first.element('bookingPushWelcome').open,true);
    await first.element('bookingPushWelcomeOpen').onclick();
    const second=await harness({stored:first.ls});
    second.auth('admin');await settle();
    assert.equal(second.element('bookingPushWelcome').open,false);
    assert.equal(second.count('register'),0);
    second.notification.permission='granted';second.fire('focus');await settle();
    assert.equal(second.count('register'),1);
});
test('postponing the welcome survives a restart without registering or prompting',async()=>{
    const h=await harness();
    h.auth('person');await settle();h.element('bookingPushWelcomeLater').onclick();
    const next=await harness({stored:h.ls});
    next.auth('person');await settle();
    assert.equal(next.element('bookingPushWelcome').open,false);
    assert.equal(next.prompts,0);
});
test('test action explains a block and sends only after a connected device is confirmed',async()=>{
    const h=await harness();h.auth('admin');await h.open();
    await h.element('bookingPushTest').onclick();
    assert.match(h.element('bookingPushStatus').textContent,/차단되어 테스트를 보낼 수 없어요/);
    assert.equal(h.count('test'),0);
    h.notification.permission='default';h.allowNextPrompt();
    await h.element('bookingPushTest').onclick();
    assert.ok(h.interactions.lastIndexOf('register')<h.interactions.lastIndexOf('test'));
    assert.equal(h.count('register'),1);
    assert.equal(h.count('test'),1);
    assert.match(h.element('bookingPushStatus').textContent,/푸시 서버가 테스트를 수락/);
    const timeout=[...h.timers].find(t=>t.wait===15000);
    timeout.fn();
    assert.match(h.element('bookingPushStatus').textContent,/수신을 확인하지 못했어요/);
    h.pulse({notification:{title:'국제테니스장 테스트 알림',body:'가상 테스트'}});
    assert.match(h.element('bookingPushStatus').textContent,/실제로 받았어요/);
    assert.match(h.element('bookingForegroundReceipt').textContent,/도착/);
    await h.element('bookingPushReconnect').onclick();
    assert.equal(h.deletedTokens,1);
    assert.equal(JSON.parse(h.ls.getItem(key)).token,'reconnected-token');
    assert.equal(h.count('test'),1,'reconnecting must not dispatch another test');
});
test('common admin settings confirm beside save without claiming the device is connected',async()=>{
    const h=await harness({adminView:true});h.auth('admin');await h.open();
    h.element('bookingPushStaff').checked=true;
    await h.element('bookingPushAdminSave').onclick();
    assert.equal(h.requests.find(r=>r.action==='config').admin,true);
    assert.match(h.element('bookingPushAdminSaveStatus').textContent,/공통 설정을 저장/);
    assert.equal(h.count('register'),0);
    assert.equal(h.element('bookingPushDevice').checked,false);
});

test('common save is visibly pending and reports success only after the server confirms it',async()=>{
    const h=await harness({adminView:true});h.auth('admin');await h.open();
    const release=h.holdSave(),task=h.element('bookingPushAdminSave').onclick();
    await settle();
    const toast=h.element('bookingPushSaveToast');
    assert.equal(toast.hidden,false);
    assert.equal(toast.dataset.state,'saving');
    assert.equal(h.element('bookingPushAdminSave').disabled,true);
    await h.element('bookingPushAdminSave').onclick();
    assert.equal(h.count('config'),1);
    release();await task;
    assert.equal(toast.dataset.state,'saved');
    assert.match(toast.textContent,/저장 완료/);
    assert.equal(h.element('bookingPushAdminSave').disabled,false);
    const timer=[...h.timers].find(t=>t.wait===5000);assert.ok(timer);
    timer.fn();assert.equal(toast.hidden,true);
});
test('common save errors stay visible and never claim success',async()=>{
    const h=await harness({adminView:true});h.auth('admin');await h.open();
    h.rejectSave();await h.element('bookingPushAdminSave').onclick();
    const toast=h.element('bookingPushSaveToast');
    assert.equal(toast.dataset.state,'error');
    assert.match(toast.textContent,/관리자 권한/);
    assert.equal(toast.hidden,false);
    assert.equal(h.element('bookingPushAdminSave').disabled,false);
});
test('quiet hours and inbox save show their own confirmed toast without registering the device',async()=>{
    const h=await harness({adminView:true});h.auth('admin');await h.open();
    h.element('bookingPushQuietEnabled').checked=true;
    await h.element('bookingPushQuietSave').onclick();
    assert.equal(h.element('bookingPushSaveToast').textContent,'방해 금지 시간 저장 완료');
    h.element('bookingInboxDays').value='7';h.element('bookingInboxCount').value='20';
    await h.element('bookingInboxSave').onclick();
    assert.equal(h.element('bookingPushSaveToast').textContent,'알림 보관 설정 저장 완료');
    assert.equal(h.count('register'),0);
});

test('bell opens history directly and existing in-dialog settings remains reachable without marking history as read',async()=>{
    const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
    assert.match(html,/<details id="bookingHeaderNoticeMenu" hidden>[\s\S]*?id="bookingHeaderBell"[\s\S]*?id="bookingHeaderHistory"[\s\S]*?id="bookingHeaderSettings"[\s\S]*?<\/details>\s*<span id="welcomeMsg"/);
    const h=await harness({mobile:false});
    h.setUnread(3);h.auth('admin');await settle();
    assert.equal(h.element('bookingHeaderNoticeMenu').hidden,false);
    assert.equal(h.element('bookingHeaderUnread').textContent,'3');
    await h.element('bookingHeaderBell').onclick();
    assert.equal(h.count('view'),0);
    assert.equal(h.element('bookingPushInboxPanel').hidden,false);
    assert.equal(h.element('bookingPushSettingsPanel').hidden,true);
    assert.equal(h.detailRequests,0);
    assert.equal(h.element('bookingPushDisplayMode').textContent,'알림 설정');
    await h.element('bookingPushDisplayMode').onclick();
    assert.equal(h.count('view'),1);
    assert.equal(h.element('bookingPushInboxPanel').hidden,true);
    assert.equal(h.element('bookingPushSettingsPanel').hidden,false);
    assert.equal(h.element('bookingHeaderUnread').textContent,'3');
    h.auth(null);await settle();
    assert.equal(h.element('bookingHeaderUnread').hidden,true);
    assert.equal(h.element('bookingHeaderNoticeMenu').hidden,true);
});

test('combined inbox sorts sent and received globally, preserves both directions, and pages the merged result',async()=>{
    const history=script.slice(script.indexOf("    let inboxMode='received'"),script.indexOf('    function directionPill'));
    const reads=[];
    const context=vm.createContext({
        auth:{currentUser:{uid:'preview'}},
        call:async(action,{page,pageSize})=>{
            reads.push([action,page,pageSize]);
            if(pageSize===10)return {entries:[{id:'r1',bookingAt:30}],page,total:21};
            const rows=Array.from({length:21},(_,i)=>({id:'r'+(i+1),bookingAt:30-i}));
            return {pageCount:2,entries:rows.slice((page-1)*20,page*20),unread:2,policy:{count:30}};
        },
        manualMemberNoticeRequest:async ({action})=>{
            assert.equal(action,'manualSent');
            return {entries:[{id:'same-account',at:31},{id:'s2',at:5}]};
        }
    });
    vm.runInContext(history,context);
    const newest=await context.getInboxPage(1,10,'all','newest');
    assert.equal(newest.total,23);
    assert.equal(newest.pageCount,3);
    assert.equal(newest.entries[0].direction,'sent');
    assert.equal(newest.entries[1].id,'r1');
    const oldest=await context.getInboxPage(1,10,'all','oldest');
    assert.equal(oldest.entries[0].id,'s2');
    assert.equal(oldest.entries[1].id,'r21');
    const sent=await context.getInboxPage(1,10,'sent','oldest');
    assert.deepEqual(Array.from(sent.entries,r=>r.direction),['sent','sent']);
    assert.equal(reads.length,2,'changing direction or sort reuses the received scan');
    assert.ok(reads.some(([,page,size])=>page===2&&size===20));
    context.auth.currentUser={uid:'another'};
    await context.getInboxPage(1,10,'all','newest');
    assert.equal(reads.length,4,'no cached inbox is shared across accounts');
    context.invalidateNoticeQueries();
    await context.getInboxPage(1,10,'all','newest');
    assert.equal(reads.length,6,'explicit invalidation reloads the inbox');
});

test('checked sent and received rows use distinct delete operations and preserve the recipient warning',async()=>{
    const source=script.slice(script.indexOf('    function syncInboxDelete'),script.indexOf('    function renderSentInboxRow'));
    const received='a'.repeat(64),sent='b'.repeat(64),same='c'.repeat(64);
    const checked=[{value:received,dataset:{direction:'received'}},{value:sent,dataset:{direction:'sent'}},
        {value:same,dataset:{direction:'received'}},{value:same,dataset:{direction:'sent'}}];
    const el={bookingPushInbox:{querySelectorAll:()=>checked,querySelector:()=>checked[0]},
        bookingInboxDelete:{},bookingPushDialog:{open:true},bookingPushInboxPanel:{hidden:false}};
    const notes=[],calls=[];
    let loads=0;
    const vmc=vm.createContext({inboxDeleting:false,invalidateNoticeQueries(){},$:id=>el[id],auth:{currentUser:{uid:'manager'}},noticeIdOk:id=>/^[a-f0-9]{64}$/.test(id),
        confirm:note=>{notes.push(note);return true;},status:note=>notes.push(note),loadInbox:async()=>{loads++;},
        call:async(action,data)=>{calls.push([action,...data.ids]);},
        manualMemberNoticeRequest:async data=>{calls.push([data.action,...data.ids]);}});
    vm.runInContext(source,vmc);
    await vmc.deleteSelectedInboxRows();
    assert.deepEqual(calls,[['deleteInbox',received,same],['manualDeleteSent',sent,same]]);
    assert.equal(loads,1);
    assert.match(notes[0],/내 목록에서만/);
    assert.match(notes.at(-1),/받는 회원의 알림함은 그대로/);
});

test('inbox background reads are limited by visibility, device state and active inbox',async()=>{
    const code=script.slice(script.indexOf('    function unreadPollDelay()'),script.indexOf('    function ensureInboxReadStyles'));
    const nodes={bookingPushDialog:{open:false},bookingPushInboxPanel:{hidden:false}};
    let now=600000,reads=0,registered=true;
    const context=vm.createContext({
        $:id=>nodes[id],Date:{now:()=>now},auth:{currentUser:{uid:'admin'}},document:{visibilityState:'visible'},
        registeredHere:()=>registered,inboxMode:'received',unreadTask:null,lastUnreadAt:0,unreadSequence:0,
        observedUnread:null,lastForegroundAt:0,showUnread(){},call:async()=>{reads++;return {unread:0};}
    });
    vm.runInContext(code,context);
    await context.refreshUnread(false,true);
    now+=290000;
    await context.refreshUnread(false,true);
    assert.equal(reads,1);
    now+=10000;
    await context.refreshUnread(false,true);
    assert.equal(reads,2);
    registered=false;
    now+=120000;
    await context.refreshUnread(false,true);
    assert.equal(reads,3);
    nodes.bookingPushDialog.open=true;
    now+=60000;
    await context.refreshUnread(false,true);
    assert.equal(reads,4);
    context.document.visibilityState='hidden';
    now+=400000;
    await context.refreshUnread(false,true);
    assert.equal(reads,4);
    context.document.visibilityState='visible';
    await context.refreshUnread(true,true);
    assert.equal(reads,5,'confirmed push can trigger an immediate refresh');
});
