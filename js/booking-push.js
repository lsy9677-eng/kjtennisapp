(function () {
    'use strict';
    const $=id=>document.getElementById(id);
    const root=window.location.origin+'/';
    const route='https://asia-northeast3-tenniskj.cloudfunctions.net/bookingPushSettings';
    const key='kj-booking-push-device-v1';
    const welcomeKey='kj-booking-push-welcome-v1';
    const optInKey=uid=>key+':opt-in:'+uid;
    const snoozeKey=uid=>welcomeKey+':later:'+uid;
    const snoozeWelcome=uid=>{
        if(!uid)return;
        try{localStorage.setItem(snoozeKey(uid),String(Date.now()+7*86400000));}catch(_){}
    };
    const welcomeSnoozed=uid=>{
        try{return Number(localStorage.getItem(snoozeKey(uid)))>Date.now();}catch(_){return false;}
    };
    const rememberOptIn=(uid,on)=>{
        if(!uid)return;
        try{if(on)localStorage.setItem(optInKey(uid),'1');else localStorage.removeItem(optInKey(uid));}catch(_){}
    };
    const remembered=uid=>{
        try{return localStorage.getItem(optInKey(uid))==='1';}catch(_){return false;}
    };
    const pushSupported=()=>('Notification' in window)&&('serviceWorker' in navigator)&&('PushManager' in window);
    const registeredHere=uid=>!!uid&&local()?.uid===uid&&window.Notification?.permission==='granted';
    const wantsDevice=uid=>!!uid&&(remembered(uid)||local()?.uid===uid);
    const permissionHelp=()=>{
        if(!/Android/i.test(navigator.userAgent||''))return '브라우저 또는 기기 설정에서 이 사이트의 알림을 허용해 주세요.';
        const installed=window.matchMedia?.('(display-mode: standalone)').matches||(document.referrer||'').startsWith('android-app://');
        return installed
            ?'휴대폰 설정 → 알림 → 앱 알림에서 예약 앱을 허용한 뒤 이 화면으로 돌아오세요. Chrome에서 열었다면 사이트 알림도 허용해 주세요.'
            :'Chrome에서 예약 사이트를 열고 주소 왼쪽 사이트 정보 → 권한 → 알림을 허용해 주세요. Chrome 앱 알림도 켜져 있어야 해요.';
    };
    const blockedPermission=error=>['messaging/permission-blocked','messaging/permission-default'].includes(error?.code);
    const noticeIdOk=id=>typeof id==='string'&&/^[0-9a-f]{64}$/.test(id);
    const refundPostIdOk=id=>typeof id==='string'&&/^[A-Za-z0-9]{20}$/.test(id);
    const refundSmsSessionKey='kjtennis-refund-sms-link';
    const noticeSessionKey='kjtennis-booking-notice-link';
    let linkSequence=0,inboxSequence=0,inboxPage=1,inboxPages=1;
    let unreadSequence=0,unreadTask=null,lastUnreadAt=0,pushViewSequence=0;
    let account=null, view=null, busy=false, sdkPromise, foreground=false, offeredUid=null;
    const openedInboxIds=new Set();
    let reconnect=null, lastReconnect=null, logoutUid=null, retryTimer=null, blockedUid=null;
    const defaultNotes=Object.freeze({
        member:'예약 상세의 계좌와 금액을 확인해 입금해 주세요. 관리자 승인 후 예약이 확정됩니다.',
        admin:'새 가예약입니다. 입금 내역을 확인한 뒤 예약 현황에서 승인해 주세요.',
    });
    const displayNote=(value,role)=>value?.trim()||defaultNotes[role];
    const production=()=>APP_ENV.mode==='production'&&window.location.origin==='https://tenniskj-app.pages.dev';
    const local=()=>{
        try {const saved=JSON.parse(localStorage.getItem(key));return saved?.uid&&saved?.token?saved:null;}catch(_){return null;}
    };
    const status=text=>{$('bookingPushStatus').textContent=text;};
    let saveToastTimer;
    function clearSaveToast(){
        if(saveToastTimer)clearTimeout(saveToastTimer);
        saveToastTimer=null;
        const toast=$('bookingPushSaveToast');
        if(toast){toast.hidden=true;toast.textContent='';}
    }
    function showSaveToast(state,text){
        clearSaveToast();
        const toast=$('bookingPushSaveToast');
        if(!toast||!$('bookingPushDialog')?.open)return;
        toast.dataset.state=state;
        toast.hidden=false;
        toast.textContent=text;
        if(state==='saved')saveToastTimer=setTimeout(clearSaveToast,5000);
    }
    const saveError=e=>e?.code?e.message:'저장 여부를 확인하지 못했어요. 연결 상태를 확인하고 다시 시도해 주세요.';
    const message={
        queued:'발송 대기',accepted:'푸시 서버 수락',partial:'일부 기기 발송 실패',
        failed:'푸시 발송 실패',unknown:'전송 여부 확인 필요',inbox_only:'알림함에만 저장',quiet_hours:'방해 금지 시간 · 알림함에 저장',
    };
    async function call(action,data={}){
        const user=auth.currentUser;
        if(!production()||!user)throw Error('로그인 후 사용하세요.');
        const response=await fetch(route,{method:'POST',cache:'no-store',signal:AbortSignal.timeout(8000),
            headers:{'Content-Type':'application/json',Authorization:'Bearer '+await user.getIdToken()},
            body:JSON.stringify({data:{action,...data}})});
        const body=await response.json();
        if(!response.ok||body.error){
            const error=Error(body.error?.message||'알림 서버에 연결할 수 없어요.');
            error.code=body.error?.status;
            throw error;
        }
        return body.result;
    }
    let testReceipt=null,foregroundReceiptTimer=null,lastForegroundAt=0,observedUnread=null;
    function clearTestReceipt(){
        if(testReceipt?.timer)clearTimeout(testReceipt.timer);
        testReceipt=null;
    }
    function clearForegroundReceipt(){
        if(foregroundReceiptTimer)clearTimeout(foregroundReceiptTimer);
        foregroundReceiptTimer=null;
        const node=$('bookingForegroundReceipt');
        if(node){node.textContent='';node.hidden=true;}
    }
    function showForegroundReceipt(text){
        if(document.visibilityState==='hidden'||!auth.currentUser?.uid)return;
        clearForegroundReceipt();
        const node=$('bookingForegroundReceipt');
        if(!node)return;
        node.textContent=text;
        node.hidden=false;
        foregroundReceiptTimer=setTimeout(clearForegroundReceipt,6500);
    }
    function handleForegroundBookingPush(p,reg){
        const uid=auth.currentUser?.uid, title=p.notification?.title;
        if(!uid||local()?.uid!==uid||!title)return;
        lastForegroundAt=Date.now();
        if(title==='국제테니스장 테스트 알림'){
            if(testReceipt?.uid===uid){
                testReceipt.received=true;
                if(testReceipt.timer)clearTimeout(testReceipt.timer);
                if($('bookingPushDialog')?.open)status('이 기기가 테스트 푸시를 실제로 받았어요.');
            }
            showForegroundReceipt('이 기기에 테스트 푸시가 도착했어요.');
        }else{
            invalidateNoticeQueries();
            showForegroundReceipt('새 예약 알림이 도착했어요. 상단 알림함을 확인해 주세요.');
        }
        if(Notification.permission==='granted'){
            reg.showNotification?.(title,{
                body:p.notification.body,icon:'/abc-192.png',badge:'/notification-badge.png',tag:p.messageId?'booking-fg-'+p.messageId:undefined,
                data:{bookingForeground:true,noticeId:noticeIdOk(p.data?.bookingNoticeId)?p.data.bookingNoticeId:null},
            })?.catch(()=>{});
        }
        if(title==='국제테니스장 테스트 알림')return;
        if($('bookingPushDialog')?.open&&!$('bookingPushInboxPanel')?.hidden&&
            !$('bookingPushInbox').querySelector?.('input:checked'))void loadInbox();
        else void refreshUnread(true);
    }
    function sdk() {
        if(!sdkPromise)sdkPromise=(async()=>{
            if(!('Notification' in window)||!('serviceWorker' in navigator)||!('PushManager' in window)) {
                throw Error('이 환경은 앱 푸시를 지원하지 않아요. 브라우저나 홈 화면에서 앱을 열어 주세요.');
            }
            if(!firebase.messaging)await new Promise((resolve,reject)=>{
                const script=document.createElement('script');
                script.src='https://www.gstatic.com/firebasejs/9.6.1/firebase-messaging-compat.js';
                script.onload=resolve;script.onerror=()=>reject(Error('앱 알림 모듈을 불러오지 못했어요.'));
                document.head.append(script);
            });
            if(!await firebase.messaging.isSupported())throw Error('이 브라우저는 푸시 알림을 지원하지 않아요.');
            const reg=await navigator.serviceWorker.register(root+'sw.js',{scope:root,updateViaCache:'none'});
            const messaging=firebase.messaging();
            if(!foreground){
                foreground=true;
                messaging.onMessage(p=>handleForegroundBookingPush(p,reg));
            }
            return {messaging,reg};
        })().catch(e=>{sdkPromise=null;throw e;});
        return sdkPromise;
    }
    function setButtons(){
        const uid=auth.currentUser?.uid;
        const registered=registeredHere(uid);
        const wants=wantsDevice(uid);
        const permission=window.Notification?.permission;
        const connecting=!!uid&&reconnect?.uid===uid;
        const blocked=permission==='denied'||(!!uid&&blockedUid===uid);
        $('bookingPushDisplayMode').disabled=busy;
        const device=$('bookingPushDevice');
        device.checked=wants;
        device.disabled=busy||(!wants&&!view?.ready);
        $('bookingPushDeviceHelp').textContent=!pushSupported()?'이 환경에서는 알림을 받을 수 없어요. 예약 앱이나 Chrome에서 열어 주세요.'
            :blocked?'알림 차단 중 · '+permissionHelp()
            :connecting?'이 기기의 알림을 자동으로 연결하고 있어요.'
            :registered?'이 기기의 알림이 연결됐어요. 예약 알림은 발생하면 자동으로 와요.'
            :wants?(permission==='granted'?'알림 연결을 다시 시도할게요.':'휴대폰에서 알림을 허용하고 돌아오면 자동으로 연결해요.')
            :'알림을 받을 휴대폰마다 한 번만 켜 주세요.';
        const test=$('bookingPushTest');
        test.disabled=busy||connecting||!uid||!pushSupported();
        const retry=$('bookingPushReconnect');
        if(retry)retry.disabled=busy||connecting||!uid||!wants||permission!=='granted';
        test.textContent=blocked?'알림 허용 방법 보기':registered?'이 기기로 테스트':'알림 연결 후 테스트';
        const lock=busy||!view?.admin;
        $('bookingPushAdminProcessing').disabled=lock||typeof view?.adminProcessingNotices!=='boolean';
        for(const id of ['bookingPushQuietEnabled','bookingPushQuietStart','bookingPushQuietEnd','bookingPushQuietSave'])$(id).disabled=lock||!view?.adminQuietHours;
        for(const id of ['bookingPushMember','bookingPushStaff','bookingPushMemberNote','bookingPushStaffNote','bookingPushAdminSave'])$(id).disabled=lock;
    }
    function renderView(v){
        view=v;
        $('bookingPushAdmin').hidden=!v.admin;
        $('bookingPushAdminPersonal').hidden=!v.admin||typeof v.adminProcessingNotices!=='boolean';
        $('bookingPushAdminQuiet').hidden=!v.admin||!v.adminQuietHours;
        if(v.admin){
            if(v.adminQuietHours){
                $('bookingPushQuietEnabled').checked=v.adminQuietHours.enabled;
                $('bookingPushQuietStart').value=v.adminQuietHours.start;
                $('bookingPushQuietEnd').value=v.adminQuietHours.end;
            }
            $('bookingPushAdminProcessing').checked=v.adminProcessingNotices!==false;
            $('bookingPushMember').checked=v.settings.member;
            $('bookingPushStaff').checked=v.settings.admin;
            $('bookingPushMemberNote').value=displayNote(v.settings.memberNote,'member');
            $('bookingPushStaffNote').value=displayNote(v.settings.adminNote,'admin');
        }
        setButtons();
    }
    function showUnread(count){
        const badge=$('bookingHeaderUnread'),bell=$('bookingHeaderBell');
        if(!badge||!bell||!Number.isInteger(count)||count<0)return;
        badge.hidden=count===0;
        badge.textContent=count>99?'99+':count?String(count):'';
        bell.setAttribute?.('aria-label',count?'예약 알림, 미확인 '+count+'개':'예약 알림');
    }
    function unreadPollDelay(){
        if($('bookingPushDialog')?.open&&!$('bookingPushInboxPanel')?.hidden&&inboxMode!=='sent')return 60000;
        return registeredHere(auth.currentUser?.uid)?300000:120000;
    }
    async function refreshUnread(force=false,periodic=false){
        const uid=auth.currentUser?.uid;
        if(!uid||document.visibilityState==='hidden')return;
        if(unreadTask?.uid===uid){if(force)unreadTask.again=true;return;}
        if(!force&&Date.now()-lastUnreadAt<(periodic?unreadPollDelay():15000))return;
        const seq=++unreadSequence,task={uid};
        unreadTask=task;
        lastUnreadAt=Date.now();
        try{
            const {unread}=await call('inboxUnread');
            if(auth.currentUser?.uid===uid&&seq===unreadSequence&&Number.isInteger(unread)){
                const prior=observedUnread;
                observedUnread=unread;
                showUnread(unread);
                if(prior!==null&&unread>prior&&Date.now()-lastForegroundAt>8000){
                    invalidateNoticeQueries();
                    showForegroundReceipt('앱 알림함에 새 예약 알림이 있어요.');
                    if($('bookingPushDialog')?.open&&!$('bookingPushInboxPanel')?.hidden&&inboxMode!=='sent'&&
                        !$('bookingPushInbox').querySelector?.('input:checked'))void loadInbox();
                }
            }
        }catch(_){} // No silent reset of an existing badge during a transient network failure.
        finally{if(unreadTask===task){unreadTask=null;if(task.again&&auth.currentUser?.uid===uid)void refreshUnread(true);}}
    }
    function ensureInboxReadStyles(){
        if($('bookingInboxReadStyles'))return;
        const style=document.createElement('style');
        style.id='bookingInboxReadStyles';
        style.textContent=`
#bookingPushInbox .booking-inbox-item{border:2px solid #cbd5e1}
#bookingPushInbox .booking-inbox-item[data-read-state="unread"]{border-color:#1d4ed8}
#bookingPushInbox .booking-inbox-select input{flex:none}
.booking-inbox-title{min-width:0;overflow-wrap:anywhere;font-weight:500}
.booking-inbox-message{white-space:pre-line}
.booking-inbox-item[data-read-state="unread"] :is(.booking-inbox-title,.booking-inbox-message){font-weight:750}
.booking-inbox-state{margin-inline-start:auto;font-size:.75rem;font-weight:650;color:#475569;white-space:nowrap}
.booking-inbox-item[data-read-state="unread"] .booking-inbox-state{color:#1e40af;font-weight:750}
body.dark-mode #bookingPushInbox .booking-inbox-item{border-color:#64748b!important}
body.dark-mode #bookingPushInbox .booking-inbox-item[data-read-state="unread"]{border-color:#93c5fd!important}
body.dark-mode .booking-inbox-state{color:#cbd5e1}
body.dark-mode .booking-inbox-item[data-read-state="unread"] .booking-inbox-state{color:#bfdbfe}`;
        document.head.append(style);
    }
    const inboxReadLabels=Object.freeze({unread:'안 읽음',read:'읽음',legacy:'이전 알림'});
    // Match the server's original read-tracking rollout. Older rows had no read status.
    const inboxReadTrackingSince=Date.parse('2026-12-07T07:22:00Z');
    function setInboxReadStyle(item,marker,state){
        item.dataset.readState=state;
        marker.textContent=inboxReadLabels[state];
    }
    function markInboxItemRead(id){
        invalidateNoticeQueries();
        if(openedInboxIds.size>=100)openedInboxIds.delete(openedInboxIds.values().next().value);
        openedInboxIds.add(id);
        // Called only for an authenticated, confirmed server read; id has already been validated.
        const item=$('bookingPushInbox').querySelector('[data-notice-id="'+id+'"]');
        const marker=item?.querySelector('.booking-inbox-state');
        if(marker&&item.dataset.readState==='unread')setInboxReadStyle(item,marker,'read');
    }
    let inboxMode='received',inboxOrderMode='newest',inboxDeleting=false;
    const canSeeSent=()=>typeof canUseBoardAuthorMenu==='function'&&canUseBoardAuthorMenu();
    function setInboxMode(mode){
        inboxMode=canSeeSent()&&['all','received','sent'].includes(mode)?mode:'received';
        for(const [id,key] of [['bookingInboxAll','all'],['bookingInboxReceived','received'],['bookingInboxSent','sent']]){
            const btn=$(id);
            if(btn)btn.setAttribute?.('aria-pressed',String(key===inboxMode));
        }
        const filters=$('bookingInboxDirections');
        if(filters)filters.hidden=!canSeeSent();
        $('bookingInboxRetention').hidden=inboxMode==='sent';
        $('bookingInboxDelete').hidden=false;
    }
    const noticeQueryCache=new Map();
    const noticeQueryTtl=60000;
    function invalidateNoticeQueries(){noticeQueryCache.clear();}
    async function memoNoticePart(part,loader){
        const uid=auth.currentUser?.uid;
        if(!uid)return loader();
        const key=uid+':'+part,old=noticeQueryCache.get(key);
        if(old&&(old.pending||old.until>Date.now()))return old.promise;
        const entry={pending:true,until:0,promise:null};
        entry.promise=Promise.resolve().then(loader).then(result=>{
            entry.pending=false;
            entry.until=Date.now()+noticeQueryTtl;
            return result;
        },err=>{
            if(noticeQueryCache.get(key)===entry)noticeQueryCache.delete(key);
            throw err;
        });
        noticeQueryCache.set(key,entry);
        return entry.promise;
    }
    async function getInboxPage(page,pageSize,mode,order){
        if(mode==='received'&&order==='newest')return memoNoticePart('received:'+page+':'+pageSize,()=>call('inbox',{page,pageSize}));
        async function getAllReceived(){
            const first=await call('inbox',{page:1,pageSize:20});
            const count=Math.min(5,Number(first.pageCount)||1);
            const siblings=await Promise.all(Array.from({length:count-1},(_,i)=>call('inbox',{page:i+2,pageSize:20})));
            const unique=new Map([first,...siblings].flatMap(p=>p.entries||[]).map(row=>[row.id,row]));
            return {...first,entries:[...unique.values()]};
        }
        const [received,sent]=await Promise.allSettled([
            mode==='sent'?Promise.resolve({entries:[]}):memoNoticePart('received:all',getAllReceived),
            mode==='received'?Promise.resolve({entries:[]}):memoNoticePart('sent:all',()=>manualMemberNoticeRequest({action:'manualSent'}))
        ]);
        if((mode==='sent'&&sent.status==='rejected')||(mode==='received'&&received.status==='rejected')||
            (received.status==='rejected'&&sent.status==='rejected'))
            throw (mode==='sent'?sent.reason:received.reason);
        const r=received.status==='fulfilled'?received.value:{entries:[]};
        const s=sent.status==='fulfilled'?sent.value:{entries:[]};
        const all=[...(r.entries||[]),...(s.entries||[]).map(row=>({...row,bookingAt:row.at,direction:'sent'}))];
        const direction=order==='oldest'?1:-1;
        all.sort((a,b)=>direction*((Number(a.bookingAt)||0)-(Number(b.bookingAt)||0))||
            String(a.id).localeCompare(String(b.id))||String(a.direction||'received').localeCompare(String(b.direction||'received')));
        const pageCount=Math.max(1,Math.ceil(all.length/pageSize));
        const current=Math.max(1,Math.min(pageCount,page));
        const warning=sent.status==='rejected'?'보낸 알림을 불러오지 못했어요.':received.status==='rejected'?'받은 알림을 불러오지 못했어요.':'';
        return {entries:all.slice((current-1)*pageSize,current*pageSize),page:current,pageCount,total:all.length,policy:r.policy,unread:r.unread,warning};
    }
    function directionPill(sent){
        const pill=document.createElement('span');
        pill.className='booking-direction '+(sent?'is-sent':'is-received');
        pill.textContent=sent?'보낸 알림':'받은 알림';
        return pill;
    }
    function syncInboxDelete(){
        $('bookingInboxDelete').disabled=inboxDeleting||!$('bookingPushInbox').querySelector?.('input:checked');
    }
    async function deleteSelectedInboxRows(){
        if(inboxDeleting)return;
        const checked=[...$('bookingPushInbox').querySelectorAll('input:checked')];
        const received=checked.filter(el=>el.dataset.direction!=='sent').map(el=>el.value).filter(noticeIdOk);
        const sent=checked.filter(el=>el.dataset.direction==='sent').map(el=>el.value).filter(noticeIdOk);
        const total=received.length+sent.length;
        if(!total)return;
        const note=sent.length?'보낸 알림은 내 목록에서만 지워지고 받는 회원의 알림함은 그대로예요.':'예약과 게시글은 지워지지 않아요.';
        if(!confirm('선택한 알림 '+total+'개를 지울까요?\n'+note))return;
        const viewer=auth.currentUser?.uid;
        if(!viewer)return;
        inboxDeleting=true;
        $('bookingInboxDelete').disabled=true;
        status('');
        const tasks=[];
        if(received.length)tasks.push(call('deleteInbox',{ids:received}));
        if(sent.length)tasks.push(manualMemberNoticeRequest({action:'manualDeleteSent',ids:sent}));
        try{
            const results=await Promise.allSettled(tasks);
            if(viewer!==auth.currentUser?.uid||!$('bookingPushDialog')?.open)return;
            const failures=results.filter(r=>r.status==='rejected');
            const successes=results.length-failures.length;
            if(successes){invalidateNoticeQueries();if(!$('bookingPushInboxPanel').hidden)await loadInbox();}
            if(viewer!==auth.currentUser?.uid||!$('bookingPushDialog')?.open||$('bookingPushInboxPanel').hidden)return;
            if(failures.length)status(successes?'일부 알림만 삭제됐어요. 남은 항목을 다시 선택해 주세요.':failures[0].reason?.message||'삭제 여부를 확인하지 못했어요.');
            else status(sent.length?'내 알림 목록에서 삭제했어요. 받는 회원의 알림함은 그대로예요.':'선택한 알림을 삭제했어요.');
        }finally{
            inboxDeleting=false;
            if(viewer===auth.currentUser?.uid&&$('bookingPushDialog')?.open)syncInboxDelete();
        }
    }
    function renderSentInboxRow(row){
        const item=document.createElement('article');item.className='settings-section booking-inbox-item is-sent';
        const top=document.createElement('label');top.className='booking-inbox-select booking-inbox-row-head';
        const name=document.createElement('strong');name.className='booking-inbox-title';name.textContent='받는 회원: '+row.name;
        if(noticeIdOk(row.id)){
            const check=document.createElement('input');check.type='checkbox';check.value=row.id;check.dataset.direction='sent';
            check.setAttribute('aria-label',row.name+'님에게 보낸 알림 삭제 선택');check.onchange=syncInboxDelete;
            top.append(check);
        }
        top.append(directionPill(true),name);item.append(top);
        const stamp=document.createElement('small');stamp.textContent=new Date(row.bookingAt).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});item.append(stamp);
        const body=document.createElement('p');body.className='booking-inbox-message';body.textContent=row.body;item.append(body);
        const result=document.createElement('small');result.className='booking-inbox-delivery';
        const label=typeof manualDeliveryLabel==='function'?manualDeliveryLabel(row.delivery):(message[row.delivery]||'푸시 상태 확인 불가');
        result.textContent='알림함 저장 · '+label;item.append(result);
        return item;
    }
    async function loadInbox(page=inboxPage){
        ensureInboxReadStyles();
        const user=auth.currentUser?.uid, seq=++inboxSequence;
        const unreadSeq=++unreadSequence;
        const list=$('bookingPushInbox');
        const current=()=>user===auth.currentUser?.uid&&seq===inboxSequence;
        $('bookingInboxPrevious').disabled=true;
        $('bookingInboxNext').disabled=true;
        $('bookingInboxDelete').disabled=true;
        try{
            const pageSize=Number($('bookingInboxPageSize').value)===20?20:10;
            const {entries,policy,page:actual,pageCount,total,unread,warning}=await getInboxPage(page,pageSize,inboxMode,inboxOrderMode);
            if(!current())return;
            if(unreadSeq===unreadSequence&&Number.isInteger(unread)){observedUnread=unread;showUnread(unread);}
            inboxPage=actual||1;
            inboxPages=pageCount||1;
            $('bookingInboxPage').textContent=inboxPage+' / '+inboxPages+' 페이지 · '+(total??entries.length)+'개';
            $('bookingInboxPrevious').disabled=inboxPage<=1;
            $('bookingInboxNext').disabled=inboxPage>=inboxPages;
            if(policy&&!$('bookingInboxRetention').open){
                $('bookingInboxCount').value=String(policy.count);
                $('bookingInboxDays').value=String(policy.days);
            }
            list.replaceChildren();
            if(warning){const warn=document.createElement('p');warn.className='booking-inbox-warning';warn.textContent=warning;list.append(warn);}
            if(!entries.length){if(!warning)list.textContent=inboxMode==='sent'?'표시할 보낸 알림이 없어요. 이 기능을 넣기 전에 보낸 알림은 표시되지 않습니다.':'저장된 예약 알림이 없어요.';return;}
            entries.forEach(n=>{
                if(n.direction==='sent'){list.append(renderSentInboxRow(n));return;}
                const item=document.createElement('article');
                item.className='settings-section booking-inbox-item';
                if(noticeIdOk(n.id))item.dataset.noticeId=n.id;
                const h=document.createElement('span');h.className='booking-inbox-title';h.textContent=n.title;
                const label=document.createElement('label'), check=document.createElement('input');
                label.className='booking-inbox-select';
                check.type='checkbox';check.value=n.id;
                check.setAttribute('aria-label',n.title+' 알림 삭제 선택');
                check.dataset.direction='received';check.onchange=syncInboxDelete;
                label.classList?.add('booking-inbox-row-head');
                label.append(check,directionPill(false),h);
                const marker=document.createElement('span');marker.className='booking-inbox-state';
                const state=Number.isFinite(n.bookingAt)&&n.bookingAt>=inboxReadTrackingSince
                    ? n.unread===true&&!openedInboxIds.has(n.id)?'unread':'read'
                    : 'legacy';
                setInboxReadStyle(item,marker,state);
                label.append(marker);
                item.append(label);
                const stamp=document.createElement('small');
                if(Number.isFinite(n.bookingAt))stamp.textContent=new Date(n.bookingAt).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
                if(stamp.textContent)item.append(stamp);
                const p=document.createElement('p');p.className='booking-inbox-message';p.textContent=n.body;
                item.append(p);
                if(n.bank){const bank=document.createElement('p');bank.textContent='현재 구장 입금 계좌: '+n.bank;item.append(bank);}
                if(n.role==='admin'&&message[n.delivery]){
                    const report=document.createElement('small');report.textContent=message[n.delivery];item.append(report);
                }
                if(noticeIdOk(n.id)){
                    const button=document.createElement('button');
                    button.type='button';button.className='account-secondary';
                    button.textContent=n.kind==='refund_requested'&&n.role==='admin'?'취소 요청 글 열기':
                        n.pendingCancel?'가예약 취소 요청 열기':
                        ['received','deposit_reported'].includes(n.kind)&&n.role==='admin'?'해당 예약 열기':
                        n.role==='admin'&&n.kind==='cancel_requested'?'취소 요청 게시판 열기':
                        n.role==='admin'&&n.kind==='canceled'?'취소 내역 확인':'알림 자세히 보기';
                    button.onclick=()=>openNotice(n.id);
                    item.append(button);
                }
                list.append(item);
            });
        }catch(e){if(current())list.textContent=e.message;}
    }
    function showNoticeDetail(title,body){
        const detail=$('bookingNoticeDetail');
        $('bookingNoticeDetailTitle').textContent=title;
        $('bookingNoticeDetailBody').textContent=body;
        if(!detail.open)detail.showModal();
    }
    window.bookingRefundPost=(action,data)=>call(action,data);
    async function openRefundSmsPost(id) {
        const uid=auth.currentUser?.uid;
        if(!uid||!refundPostIdOk(id))return;
        const seq=++linkSequence;
        const active=()=>seq===linkSequence&&auth.currentUser?.uid===uid;
        showNoticeDetail('취소/환불 요청','비공개 요청글을 불러오는 중…');
        try{
            const post=await call('refundPost',{postId:id});
            for(let i=0;i<40&&active()&&currentUser?.uid!==uid;i++){
                if(!$('bookingNoticeDetail').open)return;
                await new Promise(resolve=>setTimeout(resolve,125));
            }
            if(!active()||!$('bookingNoticeDetail').open)return;
            if(currentUser?.uid!==uid||post?.privateRefund!==true||
                !(post.own===true||(post.canCopyRefund===true&&isAdmin))){
                throw Error('이 계정에서 열 수 있는 비공개 요청글이 아닙니다.');
            }
            $('bookingNoticeDetail').close();
            currentBoardFilter='취소/환불';
            if(typeof setRefundBoardVenue==='function')setRefundBoardVenue(post.center||'국제',false);
            const filter=$('boardRefundFilter');
            document.querySelectorAll('.filter-btn').forEach(el=>el.classList.toggle('active',el===filter));
            goTab('board');
            showPost(id,post);
        }catch(_){
            if(active()&&$('bookingNoticeDetail').open)showNoticeDetail('취소/환불 요청',
                '비공개 글을 열지 못했어요. 관리자 계정 또는 요청을 작성한 계정으로 로그인한 뒤 문자 링크를 다시 열어 주세요.');
        }
    }
    function clearPrivateRefundOnAccountChange(){
        if(!currPost?.privateRefund)return;
        closeModal('modalView');
        currPostId=null;
        currPost=null;
        for(const id of ['vTitle','vAuthor','vContent','copyRefundStatus'])$(id).textContent='';
        $('copyRefundAccount').onclick=null;
        $('copyRefundAccount').hidden=true;
    }
    // Legacy stored notices expose the schedule, not the request ID. Read only
    // those exact slots and verify the original server-issued notice fingerprint.
    async function resolveOriginalBooking(notice, uid){
        if(notice.role!=='admin'||notice.kind!=='received'||!isAdmin||
           currentUser?.uid!==uid||!noticeIdOk(notice.id)||!window.crypto?.subtle)return null;
        const center=notice.center||'국제', courts={'국제':8,'능동':8,'동부':7,'원도심':4};
        if(!Object.hasOwn(courts,center)||(typeof canManageVenue==='function'&&!canManageVenue(center)))return null;
        const line=typeof notice.body==='string'?notice.body.split('\n',1)[0]:'';
        const [date,...parts]=line.split(' · ');
        const groups=parts[0]===center+'테니스장'?parts.slice(1):parts;
        if(!/^\d{4}-\d{2}-\d{2}$/.test(date)||!groups.length||groups.length>courts[center])return null;
        const slots=[];
        for(const group of groups){
            const match=/^([1-8])코트 ((?:(?:[0-9]|1[0-9]|2[0-3])시)(?:, (?:[0-9]|1[0-9]|2[0-3])시)*)$/.exec(group);
            if(!match||Number(match[1])>courts[center])continue;
            for(const hour of match[2].split(', '))slots.push({court:Number(match[1]),time:Number(hour.slice(0,-1))});
        }
        if(!slots.length||slots.length>24)return null;
        const results=await Promise.all(slots.map(async ({court,time})=>{
            const id=[center,date,court,time].join('_');
            const snap=await db.collection('reservations').doc(id).get({source:'server'});
            const data=snap.data();
            if(!data||data.date!==date||data.center!==center||data.court!==court||data.time!==time||
               !['PENDING','BOOKED'].includes(data.status)||!/^[A-Za-z0-9_.:-]{1,200}$/.test(data.requestId??''))return null;
            const digest=await window.crypto.subtle.digest('SHA-256',new TextEncoder().encode('booking-received:'+data.requestId+':'+uid));
            const fingerprint=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
            if(fingerprint!==notice.id)return null;
            return {name:typeof data.name==='string'?data.name.slice(0,40):'',court,time,status:data.status};
        }));
        const found=results.filter(Boolean).sort((a,b)=>a.court-b.court||a.time-b.time);
        return found.length?{name:found[0].name,date,center,slots:found}:null;
    }
    async function openNotice(id){
        const uid=auth.currentUser?.uid;
        if(!uid||!noticeIdOk(id))return;
        const seq=++linkSequence;
        const stillCurrent=()=>seq===linkSequence&&auth.currentUser?.uid===uid;
        if($('bookingPushDialog').open)$('bookingPushDialog').close();
        showNoticeDetail('예약 알림','알림을 불러오는 중…');
        try{
            const notice=await call('detail',{id,markRead:true});
            if(auth.currentUser?.uid===uid){
                markInboxItemRead(id);
                void refreshUnread(true);
            }
            if(!stillCurrent())return;
            const staff=notice.role==='admin';
            const received=staff&&notice.kind==='received';
            const deposit=staff&&notice.kind==='deposit_reported';
            const refund=staff&&notice.kind==='refund_requested';
            const requested=staff&&notice.kind==='cancel_requested';
            const canceled=staff&&notice.kind==='canceled';
            if(received||deposit||refund||requested||canceled){
                for(let i=0;i<40&&stillCurrent()&&!(currentUser?.uid===uid&&isAdmin);i++){
                    if(!$('bookingNoticeDetail').open)return;
                    await new Promise(resolve=>setTimeout(resolve,125));
                }
                if(!stillCurrent()||!$('bookingNoticeDetail').open)return;
                if(currentUser?.uid!==uid||!isAdmin)throw Error('관리자 정보를 아직 불러오지 못했어요. 알림을 다시 열어 주세요.');
                let post=null;
                if(refund&&refundPostIdOk(notice.postId)){
                    try{post=await call('refundPost',{postId:notice.postId});}
                    catch(e){if(e.code!=='NOT_FOUND')throw e;}
                    if(!stillCurrent()||!$('bookingNoticeDetail').open||!isAdmin)return;
                }
                for(const id of ['modalSet','modalUserSettings']){
                    if($(id)?.style.display==='flex')closeModal(id);
                }
                const hint=$('bookingAdminNoticeHint');
                if(received&&!notice.approval){
                    goTab('list');
                    if(hint){hint.textContent='';hint.hidden=true;}
                    const booking=await resolveOriginalBooking(notice,uid);
                    if(!stillCurrent()||!isAdmin||!$('bookingNoticeDetail').open)return;
                    if(booking?.slots?.length){
                        const status={PENDING:'가예약',BOOKED:'예약 확정'};
                        const hours=booking.slots.map(s=>s.court+'코트 · '+String(s.time).padStart(2,'0')+':00~'+String(s.time+1).padStart(2,'0')+':00 · '+status[s.status]);
                        showNoticeDetail('해당 예약 상세',[
                            booking.date+' · '+booking.center+'테니스장',
                            booking.name?'예약자: '+booking.name:'',
                            ...hours,
                        ].filter(Boolean).join('\n'));
                    }else{
                        showNoticeDetail('이전 예약 알림',[notice.body,'현재 같은 예약을 찾을 수 없어요. 취소되었거나 보관 기간이 지났을 수 있습니다.'].filter(Boolean).join('\n\n'));
                    }
                    return;
                }
                if(deposit){
                    if(!notice.approval){
                        showNoticeDetail(notice.title,[notice.body,'이미 확정·취소됐거나 이용 시간이 지나 현재 승인할 가예약이 없어요.'].join('\n\n'));
                        return;
                    }
                    $('bookingNoticeDetail').close();
                    goTab('list');
                    openGroupApprove(encodeURIComponent(JSON.stringify(notice.approval)));
                    const paymentHint=$('depositApproverHint');
                    if(paymentHint)paymentHint.hidden=false;
                    return;
                }
                $('bookingNoticeDetail').close();
                if(hint){hint.textContent='';hint.hidden=true;}
                if(refund||(requested&&!('pendingCancel' in notice))){
                    const filter=$('boardRefundFilter');
                    if(filter){
                        currentBoardFilter='취소/환불';
                        if(typeof setRefundBoardVenue==='function')setRefundBoardVenue(post?.center||notice.center||'국제',false);
                        document.querySelectorAll('.filter-btn').forEach(el=>el.classList.toggle('active',el===filter));
                    }
                    goTab('board');
                    if(post)showPost(notice.postId,post);
                    else if(refund)showNoticeDetail(notice.title,'이 알림에서 원래 글을 열 수 없어 취소/환불 게시판으로 이동했어요.');
                }else{
                    goTab('list');
                    if(requested&&notice.pendingCancel)openPendingCancellationNotice(notice.pendingCancel);
                    else if(received&&notice.approval)openGroupApprove(encodeURIComponent(JSON.stringify(notice.approval)));
                    else if(canceled&&notice.expiry&&typeof window.openExpiryAudit==='function')window.openExpiryAudit(notice.center||'국제');
                    else if(hint){
                        hint.textContent=canceled?'취소 처리됨 · '+notice.body:
                            '이미 처리되었거나 현재 취소할 수 있는 가예약이 없어요.';
                        hint.hidden=false;
                        hint.focus();
                    }
                }
                return;
            }
            if(!$('bookingNoticeDetail').open)return;
            showNoticeDetail(notice.title,[notice.body,notice.bank?'현재 구장 입금 계좌: '+notice.bank:''].filter(Boolean).join('\n'));
        }catch(error){
            if(stillCurrent()&&$('bookingNoticeDetail').open)showNoticeDetail('예약 알림',error.message);
        }
    }
    window.sendBookingDepositReport=payload=>call('reportDeposit',payload);
    window.readBookingDepositReports=()=>call('depositReportStatus');
    window.confirmBookingCancellationNotice=async recoveryId=>{
        if(!production()||!auth.currentUser)return;
        try{await call('confirmCancellation',{recoveryId});}catch(_){}
    };
    window.queueBookingCancelNotice=async (target)=>{
        if(!production()||!auth.currentUser)return false;
        try{return (await call('cancelRequest',target)).queued===true;}
        catch(_){return false;} // Existing manual SMS or board remains available.
    };
    async function openPushView(history=false,mode=canSeeSent()?'all':'received'){
        if(!auth.currentUser){alert('로그인 후 이용해 주세요.');return;}
        const uid=auth.currentUser.uid;
        const dlg=$('bookingPushDialog'), seq=++pushViewSequence;
        if(history)setInboxMode(mode);
        const current=()=>uid===auth.currentUser?.uid&&seq===pushViewSequence&&dlg.open;
        inboxSequence++;
        $('bookingPushSettingsPanel').hidden=history;
        $('bookingPushInboxPanel').hidden=!history;
        $('bookingPushTitle').textContent=history?'예약 알림 내역':'예약 접수 알림 설정';
        $('bookingPushDisplayMode').textContent=history?'알림 설정':'알림 내역';
        $('bookingPushDisplayMode').disabled=busy;
        if(!dlg.open){invalidateNoticeQueries();dlg.showModal();}
        dlg.scrollTop=0;
        clearSaveToast();
        view=null; inboxPage=1;
        $('bookingInboxRetention').open=false;
        $('bookingPushAdmin').hidden=true;
        $('bookingPushAdminPersonal').hidden=true;
        $('bookingPushAdminProcessingStatus').textContent='';
        $('bookingPushAdminSaveStatus').textContent='';
        $('bookingPushQuietStatus').textContent='';
        $('bookingPushInbox').replaceChildren();
        if(history){
            status('');
            $('bookingPushInbox').textContent='알림을 불러오는 중…';
            await loadInbox(1);
            return;
        }
        setButtons();
        status('설정을 불러오는 중…');
        try{
            const v=await call('view');
            if(!current())return;
            renderView(v);
            status(v.ready?'':'푸시 연결 준비 중이에요. 기존 문자 보내기는 그대로 이용할 수 있어요.');
            if(v.ready)void resumeDevice();
        }catch(e){if(current())status(e.message);}
    }
    window.openBookingPush=()=>openPushView();
    window.openBookingNoticeInbox=(mode)=>{invalidateNoticeQueries();return openPushView(true,mode);};
    async function registerDevice(uid,cfg){
        const current=()=>auth.currentUser?.uid===uid&&logoutUid!==uid&&wantsDevice(uid)&&Notification.permission==='granted';
        const saved=local();
        if(!cfg?.ready||!current())return false;
        const {messaging,reg}=await sdk();
        let timer;
        try{
            await Promise.race([navigator.serviceWorker.ready,new Promise((_,reject)=>{
                timer=setTimeout(()=>reject(Error('앱 알림 준비가 지연되고 있어요.')),10000);
            })]);
        }finally{clearTimeout(timer);}
        if(!current())return false;
        const token=await messaging.getToken({serviceWorkerRegistration:reg,vapidKey:cfg.publicKey});
        if(!token||!current())return false;
        await call('register',{token});
        if(auth.currentUser?.uid!==uid)return false;
        localStorage.setItem(key,JSON.stringify({token,uid}));
        if(blockedUid===uid)blockedUid=null;
        rememberOptIn(uid,true);
        if(saved?.uid===uid&&saved.token!==token)await call('unregister',{token:saved.token}).catch(()=>{});
        return true;
    }
    async function enable(fromWelcome=false){
        if(busy||(!fromWelcome&&!view?.ready))return false;
        const uid=auth.currentUser?.uid;
        if(!uid||!pushSupported()){status('이 환경은 앱 알림을 지원하지 않아요.');setButtons();return false;}
        busy=true;
        // Remember the explicit choice even if the phone first requires a trip to system Settings.
        rememberOptIn(uid,true);
        setButtons();
        try{
            // Request permission directly in the click, before any network await.
            if(Notification.permission==='denied'||
               (Notification.permission!=='granted'&&await Notification.requestPermission()!=='granted')){
                status(permissionHelp());return false;
            }
            if(auth.currentUser?.uid!==uid)return false;
            const cfg=view?.ready?view:await call('view');
            if(!cfg?.ready)throw Error('알림 서버 준비 중이에요. 잠시 뒤 다시 시도해 주세요.');
            if(!await registerDevice(uid,cfg))throw Error('이 기기를 연결하지 못했어요. 앱을 다시 열면 재시도합니다.');
            lastReconnect={uid,at:Date.now(),ok:true};
            status('이 기기의 알림을 켰어요.');
            return true;
        }catch(e){
            if(auth.currentUser?.uid===uid){
                if(blockedPermission(e))blockedUid=uid;
                status(blockedPermission(e)?permissionHelp():e.message);
            }
            return false;
        }finally{busy=false;setButtons();if(!registeredHere(uid)&&blockedUid!==uid)void resumeDevice();}
    }
    async function disable(force=false){
        const uid=auth.currentUser?.uid;
        if(!uid)return true;
        if(force)logoutUid=uid;
        if(reconnect?.uid===uid)await reconnect.work;
        if(auth.currentUser?.uid!==uid)return true;
        const stored=local();
        if(force&&stored?.uid===uid)rememberOptIn(uid,true);
        try{
            if(stored?.uid===uid){
                await call('unregister',{token:stored.token});
                if(sdkPromise){const {messaging}=await sdkPromise;await messaging.deleteToken().catch(()=>{});}
                if(local()?.uid===uid)localStorage.removeItem(key);
            }
            if(!force){rememberOptIn(uid,false);snoozeWelcome(uid);}
            if(blockedUid===uid)blockedUid=null;
            if(lastReconnect?.uid===uid)lastReconnect=null;
            return true;
        }catch(e){if(!force)status(e.message);return false;}
    }
    window.disconnectBookingPushBeforeLogout=()=>Promise.race([disable(true),new Promise(resolve=>setTimeout(resolve,1200))]);
    function resumeDevice(event,retry=false){
        const uid=auth.currentUser?.uid;
        if($('bookingPushDialog')?.open)setButtons();
        if(!uid||logoutUid===uid||!production()||!pushSupported()||!wantsDevice(uid))return Promise.resolve(false);
        if(Notification.permission!=='granted'){
            if(lastReconnect?.uid===uid)lastReconnect=null;
            return Promise.resolve(false);
        }
        if(busy||document.visibilityState==='hidden')return Promise.resolve(false);
        if(reconnect?.uid===uid)return reconnect.work;
        const force=event?.type==='change'||event?.type==='online';
        const last=lastReconnect?.uid===uid?lastReconnect:null;
        if(!force&&last&&Date.now()-last.at<(last.ok?600000:3000))return Promise.resolve(last.ok);
        const hadConnection=registeredHere(uid);
        const task={uid,work:null};
        task.work=(async()=>{
            let ok=false;
            try{
                const cfg=await call('view');
                if(auth.currentUser?.uid===uid&&logoutUid!==uid)ok=await registerDevice(uid,cfg);
            }catch(e){if(auth.currentUser?.uid===uid&&blockedPermission(e))blockedUid=uid;}
            if(auth.currentUser?.uid===uid){
                lastReconnect={uid,at:Date.now(),ok};
                if(ok&&!hadConnection){
                    if($('bookingPushWelcome')?.open)$('bookingPushWelcome').close();
                    if($('bookingPushDialog')?.open)status('이 기기의 알림을 자동으로 연결했어요.');
                }
                if(!ok&&!retry&&logoutUid!==uid&&blockedUid!==uid&&!retryTimer&&Notification.permission==='granted'){
                    retryTimer=setTimeout(()=>{
                        retryTimer=null;
                        if(auth.currentUser?.uid===uid)void resumeDevice(undefined,true);
                    },5000);
                }
            }
            return ok;
        })().finally(()=>{
            if(reconnect===task)reconnect=null;
            if($('bookingPushDialog')?.open)setButtons();
        });
        reconnect=task;
        if($('bookingPushDialog')?.open)setButtons();
        return task.work;
    }
    function mountNoticeDialogHeaders(){
        if(typeof document.createElement!=='function')return;
        const style=document.createElement('style');
        style.textContent=`
#bookingPushDialog .booking-notice-top,#bookingNoticeDetail .booking-notice-top{
    position:sticky;top:0;z-index:3;display:grid;grid-template-columns:minmax(0,1fr) auto;
    align-items:center;gap:6px 10px;padding:4px 0 9px;background:var(--court-panel,#fff);
}
#bookingPushDialog .booking-notice-top .modal-head,#bookingNoticeDetail .booking-notice-top .modal-head{
    margin:0!important;text-align:left;
}
#bookingPushDialog .booking-notice-close,#bookingNoticeDetail .booking-notice-close{
    display:grid;place-items:center;min-width:44px;min-height:44px;padding:0;
    border:1px solid var(--court-line,#cbd5e1);border-radius:10px;
    background:var(--court-panel,#fff);color:var(--court-ink,#172238);font-size:23px;line-height:1;cursor:pointer;
}
#bookingPushDialog #bookingPushDisplayMode{
    grid-column:1/-1;justify-self:start;display:inline-flex;align-items:center;
    min-height:42px;margin:0;padding:6px 13px;border:1px solid #1e40af;border-radius:10px;
    background:#1d4ed8;color:white;font-size:14px;font-weight:750;cursor:pointer;
}
#bookingPushDialog #bookingPushDisplayMode:disabled{opacity:.65;cursor:wait}
#bookingPushDialog #bookingPushDisplayMode:focus-visible,.booking-notice-close:focus-visible{
    outline:2px solid var(--court-brand,#2563eb);outline-offset:2px;
}
body.dark-mode #bookingPushDialog #bookingPushDisplayMode{background:#bfdbfe;color:#102e61;border-color:#bfdbfe}
`;
        document.head.append(style);
        for(const [id,titleId] of [['bookingPushDialog','bookingPushTitle'],['bookingNoticeDetail','bookingNoticeDetailTitle']]){
            const dlg=$(id),title=$(titleId);
            if(!dlg||!title)continue;
            const header=document.createElement('div');
            header.className='booking-notice-top';
            const close=document.createElement('button');
            close.type='button';
            close.className='booking-notice-close';
            close.textContent='×';
            close.setAttribute('aria-label',id==='bookingPushDialog'?'알림 창 닫기':'알림 상세 닫기');
            close.onclick=()=>dlg.close();
            title.before(header);
            header.append(title,close);
            if(id==='bookingPushDialog')header.append($('bookingPushDisplayMode'));
        }
    }
    function mountHeaderBell(){
        const old=$('bookingHeaderNoticeMenu'),legacy=$('bookingHeaderBell');
        if(!old||!legacy)return old;
        let bell=legacy,wrapper=old;
        if(old.tagName==='DETAILS'){
            wrapper=document.createElement('div');
            wrapper.id=old.id;
            wrapper.hidden=old.hidden;
            bell=document.createElement('button');
            bell.type='button';
            bell.id=legacy.id;
            bell.setAttribute('aria-label',legacy.getAttribute('aria-label')||'예약 알림');
            bell.setAttribute('aria-controls','bookingPushDialog');
            bell.setAttribute('aria-haspopup','dialog');
            bell.append(...legacy.childNodes);
            wrapper.append(bell);
            old.replaceWith(wrapper);
        }
        bell.onclick=event=>{
            event?.preventDefault();
            return openPushView(true);
        };
        return wrapper;
    }
    window.addEventListener('DOMContentLoaded',()=>{
        const dialog=$('bookingPushDialog'); if(!dialog||!production())return;
        const welcome=$('bookingPushWelcome');
        mountNoticeDialogHeaders();
        const menu=mountHeaderBell();
        $('bookingPushDisplayMode').onclick=()=>{
            if(!busy)return openPushView($('bookingPushInboxPanel').hidden,inboxMode);
        };
        dialog.addEventListener?.('close',()=>{clearSaveToast();clearTestReceipt();});
        $('bookingPushWelcomeOpen').onclick=async()=>{
            const uid=auth.currentUser?.uid;
            if(!uid||busy)return;
            welcome.close();
            if(!await enable(true)&&auth.currentUser?.uid===uid)await openBookingPush();
        };
        $('bookingPushWelcomeLater').onclick=()=>snoozeWelcome(auth.currentUser?.uid);
        $('bookingPushDevice').onchange=async(event)=>{
            if(busy){setButtons();return;}
            if(event.currentTarget.checked){await enable();setButtons();return;}
            busy=true;setButtons();
            try{if(await disable())status('이 기기의 알림을 껐어요.');}
            finally{busy=false;setButtons();}
        };
        $('bookingPushTest').onclick=async()=>{
            const uid=auth.currentUser?.uid;
            if(busy||!uid||!pushSupported()||reconnect?.uid===uid)return;
            if(Notification.permission==='denied'||blockedUid===uid){
                status('휴대폰 알림이 차단되어 테스트를 보낼 수 없어요. '+permissionHelp());return;
            }
            const previouslyRegistered=registeredHere(uid);
            if(!previouslyRegistered&&!await enable(true))return;
            if(auth.currentUser?.uid!==uid||!registeredHere(uid))return;
            busy=true;setButtons();
            clearTestReceipt();
            const receipt={uid,received:false,timer:null};
            testReceipt=receipt;
            status('이 기기의 알림 연결을 새로 확인하고 있어요…');
            try{
                if(previouslyRegistered){
                    const cfg=await call('view');
                    if(auth.currentUser?.uid!==uid)return;
                    if(!cfg.ready){status('푸시 서비스가 꺼져 있어 이 기기로 테스트할 수 없어요.');return;}
                    if(!await registerDevice(uid,cfg))throw Error('이 기기와 알림 서버를 연결하지 못했어요. 아래 ‘이 기기 알림 다시 연결’을 눌러 주세요.');
                }
                const stored=local();
                if(auth.currentUser?.uid!==uid||stored?.uid!==uid)return;
                const result=await call('test',{token:stored.token});
                if(auth.currentUser?.uid!==uid||testReceipt!==receipt)return;
                if(!result?.accepted)throw Error('푸시 서버 수락을 확인하지 못했어요.');
                if(receipt.received)return;
                status('푸시 서버가 테스트를 수락했어요. 이 화면에서 도착을 확인하는 중이에요…');
                receipt.timer=setTimeout(()=>{
                    if(testReceipt!==receipt||receipt.received||auth.currentUser?.uid!==uid||!$('bookingPushDialog')?.open)return;
                    status('푸시 서버는 수락했지만 이 화면에서는 수신을 확인하지 못했어요. 휴대폰 알림창을 확인하고, 없으면 이 기기 알림을 다시 연결해 주세요.');
                },15000);
            }catch(e){if(auth.currentUser?.uid===uid&&testReceipt===receipt&&!receipt.received)status(e.message);}
            finally{busy=false;setButtons();}
        };
        $('bookingPushReconnect').onclick=async()=>{
            const uid=auth.currentUser?.uid;
            if(busy||!uid||!pushSupported()||reconnect?.uid===uid)return;
            if(Notification.permission!=='granted'){status(permissionHelp());return;}
            if(!wantsDevice(uid)){status('먼저 이 기기 알림을 켜 주세요.');return;}
            clearTestReceipt();
            busy=true;setButtons();
            try{
                const cfg=await call('view');
                if(!cfg.ready){status('푸시 서비스가 꺼져 있어 이 기기를 연결할 수 없어요.');return;}
                if(auth.currentUser?.uid!==uid)return;
                const stored=local(),{messaging}=await sdk();
                if(auth.currentUser?.uid!==uid)return;
                await messaging.deleteToken();
                if(auth.currentUser?.uid!==uid)return;
                if(stored?.uid===uid){
                    localStorage.removeItem(key);
                    await call('unregister',{token:stored.token}).catch(()=>{});
                }
                if(!await registerDevice(uid,cfg))throw Error('이 기기를 다시 연결하지 못했어요.');
                if(auth.currentUser?.uid===uid)status('이 기기 알림을 다시 연결했어요. ‘이 기기로 테스트’를 눌러 수신을 확인해 주세요.');
            }catch(error){if(auth.currentUser?.uid===uid)status(error.message);}
            finally{busy=false;setButtons();}
        };
        $('bookingPushAdminProcessing').onchange=async(event)=>{
            if(busy||!view?.admin){if(view)event.currentTarget.checked=view.adminProcessingNotices!==false;return;}
            const uid=auth.currentUser?.uid;
            const enabled=event.currentTarget.checked;
            const feedback=$('bookingPushAdminProcessingStatus');
            feedback.textContent='저장 중…';
            busy=true;setButtons();
            try{
                const result=await call('saveAdminProcessingNotices',{enabled});
                if(auth.currentUser?.uid!==uid||!view?.admin)return;
                view={...view,adminProcessingNotices:result.adminProcessingNotices};
                $('bookingPushAdminProcessing').checked=result.adminProcessingNotices;
                feedback.textContent=enabled?'처리 결과 알림을 켰어요.':'회원의 새 요청만 관리자 알림으로 받아요.';
            }catch(e){
                if(auth.currentUser?.uid!==uid||!view?.admin)return;
                $('bookingPushAdminProcessing').checked=view.adminProcessingNotices!==false;
                feedback.textContent=e.message;
            }finally{busy=false;setButtons();}
        };
        $('bookingPushQuietSave').onclick=async()=>{
            if(busy||!view?.adminQuietHours)return;
            const uid=auth.currentUser?.uid;
            const start=$('bookingPushQuietStart').value,end=$('bookingPushQuietEnd').value;
            const enabled=$('bookingPushQuietEnabled').checked;
            const feedback=$('bookingPushQuietStatus');
            if(!start||!end||start===end){
                feedback.textContent='시작과 종료 시간을 서로 다르게 입력해 주세요.';
                showSaveToast('error',feedback.textContent);return;
            }
            feedback.textContent='저장 중…';
            busy=true;setButtons();showSaveToast('saving','방해 금지 시간을 저장하는 중…');
            try{
                const result=await call('saveAdminQuietHours',{enabled,start,end});
                if(auth.currentUser?.uid!==uid||!view?.admin)return;
                const quiet=result?.adminQuietHours;
                if(quiet?.enabled!==enabled||quiet.start!==start||quiet.end!==end)throw Error('Save not confirmed');
                view={...view,adminQuietHours:quiet};
                $('bookingPushQuietEnabled').checked=quiet.enabled;
                $('bookingPushQuietStart').value=quiet.start;
                $('bookingPushQuietEnd').value=quiet.end;
                feedback.textContent=quiet.enabled?'방해 금지 시간 '+quiet.start+'~'+quiet.end+' (한국 시간)을 저장했어요.':'방해 금지 시간을 껐어요.';
                showSaveToast('saved','방해 금지 시간 저장 완료');
            }catch(e){
                if(auth.currentUser?.uid===uid&&view?.admin){
                    feedback.textContent=saveError(e);showSaveToast('error',feedback.textContent);
                }
            }finally{busy=false;setButtons();}
        };
        $('bookingPushReload').onclick=()=>{invalidateNoticeQueries();return loadInbox();};
        $('bookingInboxPrevious').onclick=()=>loadInbox(inboxPage-1);
        $('bookingInboxNext').onclick=()=>loadInbox(inboxPage+1);
        $('bookingInboxPageSize').onchange=()=>loadInbox(1);
        $('bookingInboxOrder').onchange=e=>{inboxOrderMode=e.currentTarget.value==='oldest'?'oldest':'newest';return loadInbox(1);};
        for(const [id,mode] of [['bookingInboxAll','all'],['bookingInboxReceived','received'],['bookingInboxSent','sent']])
            $(id).onclick=()=>{setInboxMode(mode);return loadInbox(1);};
        $('bookingInboxDelete').onclick=deleteSelectedInboxRows;
        $('bookingInboxSave').onclick=async()=>{
            const save=$('bookingInboxSave'),uid=auth.currentUser?.uid;
            if(!uid||busy||save.disabled)return;
            const days=Number($('bookingInboxDays').value),count=Number($('bookingInboxCount').value);
            if(!confirm('이 계정의 알림을 최대 '+count+'개'+(days?', '+days+'일':'')+'까지만 보관할까요? 기준을 넘은 알림은 복구할 수 없어요.'))return;
            save.disabled=true;
            busy=true;setButtons();showSaveToast('saving','알림 보관 설정을 저장하는 중…');
            try{
                const result=await call('saveInboxPolicy',{days,count});
                if(auth.currentUser?.uid!==uid)return;
                if(result?.policy?.days!==days||result?.policy?.count!==count)throw Error('Save not confirmed');
                $('bookingInboxRetention').open=false;
                status('보관 설정을 저장했어요. 기준을 넘은 알림은 자동으로 정리돼요.');
                showSaveToast('saved','알림 보관 설정 저장 완료');
                invalidateNoticeQueries();
                await loadInbox(1);
            }catch(e){
                if(auth.currentUser?.uid===uid){status(saveError(e));showSaveToast('error',saveError(e));}
            }finally{save.disabled=false;busy=false;setButtons();}
        };
        $('bookingPushAdminSave').onclick=async()=>{
            if(busy||!view?.admin)return;
            const uid=auth.currentUser?.uid,feedback=$('bookingPushAdminSaveStatus');
            const requested={
                member:$('bookingPushMember').checked,admin:$('bookingPushStaff').checked,
                memberNote:displayNote($('bookingPushMemberNote').value,'member'),
                adminNote:displayNote($('bookingPushStaffNote').value,'admin'),
            };
            feedback.textContent='공통 설정을 저장하는 중…';
            busy=true;setButtons();showSaveToast('saving','관리자 공통 설정을 저장하는 중…');
            try{
                const settings=await call('config',requested);
                if(auth.currentUser?.uid!==uid||!view?.admin)return;
                if(settings?.member!==requested.member||settings?.admin!==requested.admin)throw Error('Save not confirmed');
                renderView({...view,settings});
                feedback.textContent='관리자 공통 설정을 저장했어요. 이 휴대폰의 수신 상태는 위의 ‘이 기기 알림’에서 확인해 주세요.';
                showSaveToast('saved','관리자 공통 설정 저장 완료');
            }catch(e){
                if(auth.currentUser?.uid===uid){
                    feedback.textContent=saveError(e);showSaveToast('error',feedback.textContent);
                }
            }finally{busy=false;setButtons();}
        };
        let pendingRefund=null;
        try{
            const saved=sessionStorage.getItem(refundSmsSessionKey);
            if(refundPostIdOk(saved))pendingRefund=saved;
        }catch(_){}
        function readRefundSmsLink(){
            const url=new URL(location.href);
            if(!url.hash.startsWith('#refund-post='))return false;
            const id=url.hash.slice('#refund-post='.length);
            url.hash='';
            history.replaceState(history.state,'',url.href);
            pendingRefund=refundPostIdOk(id)?id:null;
            try{
                if(pendingRefund)sessionStorage.setItem(refundSmsSessionKey,pendingRefund);
                else sessionStorage.removeItem(refundSmsSessionKey);
            }catch(_){}
            return true;
        }
        readRefundSmsLink();
        const url=new URL(location.href);
        const fromUrl=url.searchParams.get('notice');
        let pending=fromUrl==='1'||noticeIdOk(fromUrl)?fromUrl:null;
        try{
            if(pending)sessionStorage.setItem(noticeSessionKey,pending);
            else{
                const saved=sessionStorage.getItem(noticeSessionKey);
                if(saved==='1'||noticeIdOk(saved))pending=saved;
            }
        }catch(_){}
        if(url.searchParams.has('notice')){
            url.searchParams.delete('notice');history.replaceState(history.state,'',url.href);
        }
        function routeWhenSignedIn(){
            if(!auth.currentUser){
                if(pending||pendingRefund)openModal('modalLogin');
                return;
            }
            if(pendingRefund||pending)welcome.close();
            if(pendingRefund){
                const id=pendingRefund;pendingRefund=null;pending=null;
                try{
                    sessionStorage.removeItem(refundSmsSessionKey);
                    sessionStorage.removeItem(noticeSessionKey);
                }catch(_){}
                void openRefundSmsPost(id);
                return;
            }
            const target=pending;pending=null;
            try{sessionStorage.removeItem(noticeSessionKey);}catch(_){}
            if(target==='1')void openPushView(true);
            else if(noticeIdOk(target))openNotice(target);
        }
        window.addEventListener('hashchange',()=>{
            if(readRefundSmsLink())routeWhenSignedIn();
        });
        navigator.serviceWorker?.addEventListener('message',event=>{
            const target=event.data?.id;
            if(event.data?.type!=='kj-booking-notice'||(target!=='1'&&!noticeIdOk(target)))return;
            pending=target;
            try{sessionStorage.setItem(noticeSessionKey,target);}catch(_){}
            routeWhenSignedIn();
            event.ports?.[0]?.postMessage({accepted:true});
        });
        const mobileApp=()=>/Android|iPhone|iPad|iPod/i.test(navigator.userAgent||'')||
            window.matchMedia?.('(display-mode: standalone)')?.matches;
        const canOffer=uid=>auth.currentUser?.uid===uid&&currentUser?.uid===uid&&(!isAdmin||mobileApp());
        const alreadyOffered=uid=>{
            try{return sessionStorage.getItem(welcomeKey)===uid;}catch(_){return false;}
        };
        const resume=event=>{void resumeDevice(event);void refreshUnread();};
        window.setInterval?.(()=>{void refreshUnread(false,true);},30000);
        window.addEventListener('focus',resume);
        window.addEventListener('pageshow',resume);
        window.addEventListener('online',resume);
        document.addEventListener?.('visibilitychange',resume);
        navigator.permissions?.query?.({name:'notifications'}).then(permission=>{
            permission.addEventListener('change',resume);
        }).catch(()=>{});
        window.maybeOfferBookingPush=async uid=>{
            if(!uid||!canOffer(uid)||registeredHere(uid))return;
            // The user's choice remains on across launches even when the OS still blocks delivery.
            if(wantsDevice(uid)){void resumeDevice();return;}
            if(alreadyOffered(uid)||welcomeSnoozed(uid)||offeredUid===uid)return;
            offeredUid=uid;
            for(let i=0;i<24&&canOffer(uid)&&['modalLogin','modalJoin'].some(id=>$(id)?.style.display==='flex');i++)
                await new Promise(resolve=>setTimeout(resolve,125));
            if(!canOffer(uid)||registeredHere(uid)||pending||pendingRefund||dialog.open||
               $('bookingNoticeDetail').open||['modalLogin','modalJoin','modalView'].some(id=>$(id)?.style.display==='flex'))return;
            const supported=pushSupported();
            const blocked=window.Notification?.permission==='denied'||blockedUid===uid;
            $('bookingPushWelcomeText').textContent=!supported
                ?'이 브라우저에서는 푸시를 받을 수 없어요. 설치한 예약 앱이나 알림을 지원하는 브라우저에서 다시 열어 주세요.'
                :blocked?'이 기기의 알림이 차단되어 있어요. 기기 설정에서 알림을 한 번 허용해 주세요. 이 기기 알림을 켜 둔 경우 돌아오면 자동으로 연결해요.'
                :isAdmin?'이 기기에서 새 가예약이나 취소 요청을 바로 받을 수 있어요. 이 휴대폰에서 한 번만 허용하면 돼요.'
                :'이 기기에서 가예약 접수, 예약 확정, 취소 안내를 받을 수 있어요. 이 휴대폰에서 한 번만 허용하면 돼요.';
            $('bookingPushWelcomeOpen').hidden=!supported;
            if(!welcome.open)welcome.showModal();
            try{sessionStorage.setItem(welcomeKey,uid);}catch(_){}
        };
        auth.onAuthStateChanged(user=>{
            if(!user){
                try{sessionStorage.removeItem(welcomeKey);}catch(_){}
                offeredUid=null;
            }
            if(account!==user?.uid){
                unreadSequence++;unreadTask=null;lastUnreadAt=0;openedInboxIds.clear();showUnread(0);
                invalidateNoticeQueries();
                observedUnread=null;lastForegroundAt=0;clearTestReceipt();clearForegroundReceipt();
                lastReconnect=null;logoutUid=null;blockedUid=null;
                if(retryTimer)clearTimeout(retryTimer);retryTimer=null;
            }
            if(account&&account!==user?.uid){
                view=null;
                $('bookingPushAdminPersonal').hidden=true;
                const hint=$('bookingAdminNoticeHint');
                if(hint){hint.textContent='';hint.hidden=true;}
                welcome.close();
                dialog.close();
                clearSaveToast();
                $('bookingNoticeDetail').close();
                clearPrivateRefundOnAccountChange();
                if($('modalGroupDetail')?.style.display==='flex')closeModal('modalGroupDetail');
                linkSequence++;
            }
            account=user?.uid??null;
            if(menu)menu.hidden=!user;
            if(user){void resumeDevice();void refreshUnread();}
            routeWhenSignedIn();
            if(user)void window.maybeOfferBookingPush(user.uid);
        });
    });
}());
