(function () {
    'use strict';
    const $=id=>document.getElementById(id);
    const root=window.location.origin+'/';
    const route='https://asia-northeast3-tenniskj.cloudfunctions.net/bookingPushSettings';
    const key='kj-booking-push-device-v1';
    let account=null, view=null, busy=false, sdkPromise, foreground=false;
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
    const message={
        queued:'발송 대기',accepted:'푸시 서버 수락',partial:'일부 기기 발송 실패',
        failed:'푸시 발송 실패',unknown:'전송 여부 확인 필요',inbox_only:'알림함에만 저장',
    };
    async function call(action,data={}){
        const user=auth.currentUser;
        if(!production()||!user)throw Error('로그인 후 사용하세요.');
        const response=await fetch(route,{method:'POST',cache:'no-store',signal:AbortSignal.timeout(8000),
            headers:{'Content-Type':'application/json',Authorization:'Bearer '+await user.getIdToken()},
            body:JSON.stringify({data:{action,...data}})});
        const body=await response.json();
        if(!response.ok||body.error)throw Error(body.error?.message||'알림 서버에 연결할 수 없어요.');
        return body.result;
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
                messaging.onMessage(p=>{
                    if(Notification.permission==='granted'&&p.notification?.title&&local()?.uid===auth.currentUser?.uid) {
                        reg.showNotification(p.notification.title,{
                            body:p.notification.body,icon:'/abc-192.png',tag:p.messageId ? 'booking-fg-'+p.messageId : undefined,
                            data:{bookingForeground:true},
                        }).catch(()=>{});
                    }
                    if($('bookingPushDialog')?.open)loadInbox();
                });
            }
            return {messaging,reg};
        })().catch(e=>{sdkPromise=null;throw e;});
        return sdkPromise;
    }
    function setButtons(){
        const uid=auth.currentUser?.uid;
        const registered=!!uid&&local()?.uid===uid;
        const allowed=typeof Notification!=='undefined'&&Notification.permission==='granted';
        const device=$('bookingPushDevice');
        device.checked=registered;
        device.disabled=busy||(!registered&&!view?.ready);
        $('bookingPushDeviceHelp').textContent=registered&&!allowed?'기기 또는 브라우저 설정에서 알림을 허용해야 받을 수 있어요.':'알림을 받을 휴대폰마다 켜 주세요.';
        $('bookingPushTest').disabled=busy||!view?.ready||!registered||!allowed;
        const lock=busy||!view?.admin;
        for(const id of ['bookingPushMember','bookingPushStaff','bookingPushMemberNote','bookingPushStaffNote','bookingPushAdminSave'])$(id).disabled=lock;
    }
    function renderView(v){
        view=v;
        $('bookingPushAdmin').hidden=!v.admin;
        if(v.admin){
            $('bookingPushMember').checked=v.settings.member;
            $('bookingPushStaff').checked=v.settings.admin;
            $('bookingPushMemberNote').value=displayNote(v.settings.memberNote,'member');
            $('bookingPushStaffNote').value=displayNote(v.settings.adminNote,'admin');
        }
        setButtons();
    }
    async function loadInbox(){
        const user=auth.currentUser?.uid;
        const list=$('bookingPushInbox');
        try{
            const {entries}=await call('inbox');
            if(user!==auth.currentUser?.uid)return;
            list.replaceChildren();
            if(!entries.length){list.textContent='아직 새 가예약 알림이 없어요.';return;}
            entries.forEach(n=>{
                const item=document.createElement('article');
                item.className='settings-section';
                const h=document.createElement('strong');h.textContent=n.title;
                const p=document.createElement('p');p.textContent=n.body;p.style.whiteSpace='pre-line';
                item.append(h,p);
                if(n.bank){const bank=document.createElement('p');bank.textContent='입금 계좌: '+n.bank;item.append(bank);}
                if(n.role==='admin'&&message[n.delivery]){
                    const report=document.createElement('small');report.textContent=message[n.delivery];item.append(report);
                }
                list.append(item);
            });
        }catch(e){if(user===auth.currentUser?.uid)list.textContent=e.message;}
    }
    window.openBookingPush=async function(){
        if(!auth.currentUser){alert('로그인 후 이용해 주세요.');return;}
        const uid=auth.currentUser.uid;
        const dlg=$('bookingPushDialog');
        if(!dlg.open)dlg.showModal();
        view=null; $('bookingPushAdmin').hidden=true;
        $('bookingPushInbox').replaceChildren();
        setButtons();
        status('설정을 불러오는 중…');
        try{
            const v=await call('view');
            if(uid!==auth.currentUser?.uid)return;
            renderView(v);
            status(v.ready?'알림을 받을 휴대폰마다 켜 주세요.':'푸시 연결 준비 중이에요. 기존 문자 보내기는 그대로 이용할 수 있어요.');
            await loadInbox();
        }catch(e){status(e.message);}
    };
    async function enable(){
        if(busy||!view?.ready)return;
        const user=auth.currentUser?.uid;
        busy=true;setButtons();
        try{
            if(!('Notification' in window))throw Error('이 환경은 푸시 알림을 지원하지 않아요.');
            if(await Notification.requestPermission()!=='granted')throw Error('기기의 사이트 또는 앱 설정에서 알림을 허용해 주세요.');
            const {messaging,reg}=await sdk();
            await navigator.serviceWorker.ready;
            const token=await messaging.getToken({serviceWorkerRegistration:reg,vapidKey:view.publicKey});
            if(!token||user!==auth.currentUser?.uid)throw Error('이 기기를 등록하지 못했어요.');
            await call('register',{token});
            if(user!==auth.currentUser?.uid)throw Error('로그인 상태가 바뀌었습니다.');
            localStorage.setItem(key,JSON.stringify({token,uid:user}));
            status('이 기기의 알림이 켜졌어요. 테스트 알림으로 수신을 확인해 보세요.');
        }catch(e){status(e.message);}
        finally{busy=false;setButtons();}
    }
    async function disable(force=false){
        const stored=local();
        if(!stored)return true;
        try{
            if(stored.uid===auth.currentUser?.uid)await call('unregister',{token:stored.token});
            // Drop the browser subscription as well when supported.
            if(sdkPromise){const {messaging}=await sdkPromise;await messaging.deleteToken().catch(()=>{});}
            localStorage.removeItem(key);
            return true;
        }catch(e){if(!force)status(e.message);return false;}
    }
    window.disconnectBookingPushBeforeLogout=()=>Promise.race([disable(true),new Promise(resolve=>setTimeout(resolve,1200))]);
    async function refreshDevice(user){
        const saved=local();
        if(!user||!saved||saved.uid!==user.uid||!production()||!('Notification' in window)||Notification.permission!=='granted')return;
        try{
            const cfg=await call('view');
            if(!cfg.ready)return;
            const {messaging,reg}=await sdk();
            await navigator.serviceWorker.ready;
            const token=await messaging.getToken({serviceWorkerRegistration:reg,vapidKey:cfg.publicKey});
            if(!token||auth.currentUser?.uid!==user.uid)return;
            await call('register',{token});
            if(token!==saved.token&&auth.currentUser?.uid===user.uid)await call('unregister',{token:saved.token}).catch(()=>{});
            localStorage.setItem(key,JSON.stringify({token,uid:user.uid}));
        }catch(_){}
    }
    window.addEventListener('DOMContentLoaded',()=>{
        const dialog=$('bookingPushDialog'); if(!dialog||!production())return;
        $('bookingPushDevice').onchange=async(event)=>{
            if(busy){setButtons();return;}
            if(event.currentTarget.checked){await enable();setButtons();return;}
            busy=true;setButtons();
            try{if(await disable())status('이 기기의 알림을 껐어요.');}
            finally{busy=false;setButtons();}
        };
        $('bookingPushTest').onclick=async()=>{
            const token=local()?.token;if(busy||!token)return;
            busy=true;setButtons();
            try{await call('test',{token});status('테스트 알림을 요청했어요. 휴대폰에 실제로 뜨는지 확인해 주세요.');}catch(e){status(e.message);}
            finally{busy=false;setButtons();}
        };
        $('bookingPushReload').onclick=loadInbox;
        $('bookingPushAdminSave').onclick=async()=>{
            if(busy||!view?.admin)return;
            busy=true;setButtons();
            try{
                const settings=await call('config',{
                    member:$('bookingPushMember').checked,admin:$('bookingPushStaff').checked,
                    memberNote:displayNote($('bookingPushMemberNote').value,'member'),
                    adminNote:displayNote($('bookingPushStaffNote').value,'admin'),
                });
                renderView({...view,settings});
                status('앱 알림 설정을 저장했어요. 실제 문자 발송은 하지 않습니다.');
            }catch(e){status(e.message);}
            finally{busy=false;setButtons();}
        };
        auth.onAuthStateChanged(user=>{
            if(account&&account!==user?.uid)dialog.close();
            account=user?.uid??null;
            if(user){
                refreshDevice(user);
                if(new URLSearchParams(location.search).get('notice')==='1'){
                    const url=new URL(location.href);url.searchParams.delete('notice');history.replaceState(history.state,'',url.href);
                    openBookingPush();
                }
            }
        });
    });
}());
