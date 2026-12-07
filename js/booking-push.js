(function () {
    'use strict';
    const $=id=>document.getElementById(id);
    const root=window.location.origin+'/';
    const route='https://asia-northeast3-tenniskj.cloudfunctions.net/bookingPushSettings';
    const key='kj-booking-push-device-v1';
    const welcomeKey='kj-booking-push-welcome-v1';
    const optInKey=uid=>key+':opt-in:'+uid;
    const rememberOptIn=(uid,on)=>{
        if(!uid)return;
        try{if(on)localStorage.setItem(optInKey(uid),'1');else localStorage.removeItem(optInKey(uid));}catch(_){}
    };
    const remembered=uid=>{
        try{return localStorage.getItem(optInKey(uid))==='1';}catch(_){return false;}
    };
    const pushSupported=()=>('Notification' in window)&&('serviceWorker' in navigator)&&('PushManager' in window);
    const registeredHere=uid=>local()?.uid===uid&&window.Notification?.permission==='granted';
    const noticeIdOk=id=>typeof id==='string'&&/^[0-9a-f]{64}$/.test(id);
    const refundPostIdOk=id=>typeof id==='string'&&/^[A-Za-z0-9]{20}$/.test(id);
    const refundSmsSessionKey='kjtennis-refund-sms-link';
    const noticeSessionKey='kjtennis-booking-notice-link';
    let linkSequence=0,inboxSequence=0,inboxPage=1,inboxPages=1;
    let account=null, view=null, busy=false, sdkPromise, foreground=false, offeredUid=null;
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
                            body:p.notification.body,icon:'/abc-192.png',badge:'/notification-badge.png',tag:p.messageId ? 'booking-fg-'+p.messageId : undefined,
                            data:{bookingForeground:true,noticeId:noticeIdOk(p.data?.bookingNoticeId)?p.data.bookingNoticeId:null},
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
    async function loadInbox(page=inboxPage){
        const user=auth.currentUser?.uid, seq=++inboxSequence;
        const list=$('bookingPushInbox');
        const current=()=>user===auth.currentUser?.uid&&seq===inboxSequence;
        $('bookingInboxPrevious').disabled=true;
        $('bookingInboxNext').disabled=true;
        $('bookingInboxDelete').disabled=true;
        try{
            const {entries,policy,page:actual,pageCount,total}=await call('inbox',{page,pageSize:Number($('bookingInboxPageSize').value)});
            if(!current())return;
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
            if(!entries.length){list.textContent='저장된 예약 알림이 없어요.';return;}
            entries.forEach(n=>{
                const item=document.createElement('article');
                item.className='settings-section';
                const h=document.createElement('strong');h.textContent=n.title;
                const label=document.createElement('label'), check=document.createElement('input');
                label.className='booking-inbox-select';
                check.type='checkbox';check.value=n.id;
                check.setAttribute('aria-label',n.title+' 알림 삭제 선택');
                check.onchange=()=>$('bookingInboxDelete').disabled=!list.querySelector('input:checked');
                label.append(check,h);item.append(label);
                const stamp=document.createElement('small');
                if(Number.isFinite(n.bookingAt))stamp.textContent=new Date(n.bookingAt).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
                if(stamp.textContent)item.append(stamp);
                const p=document.createElement('p');p.textContent=n.body;p.style.whiteSpace='pre-line';
                item.append(p);
                if(n.bank){const bank=document.createElement('p');bank.textContent='입금 계좌: '+n.bank;item.append(bank);}
                if(n.role==='admin'&&message[n.delivery]){
                    const report=document.createElement('small');report.textContent=message[n.delivery];item.append(report);
                }
                if(n.kind&&noticeIdOk(n.id)){
                    const button=document.createElement('button');
                    button.type='button';button.className='account-secondary';
                    button.textContent=n.kind==='refund_requested'&&n.role==='admin'?'취소 요청 글 열기':
                        n.pendingCancel?'가예약 취소 요청 열기':
                        n.kind==='received'&&n.role==='admin'?'해당 예약 열기':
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
        const line=typeof notice.body==='string'?notice.body.split('\n',1)[0]:'';
        const [date,...groups]=line.split(' · ');
        if(!/^\d{4}-\d{2}-\d{2}$/.test(date)||!groups.length||groups.length>8)return null;
        const slots=[];
        for(const group of groups){
            const match=/^([1-8])코트 ((?:(?:[0-9]|1[0-9]|2[0-3])시)(?:, (?:[0-9]|1[0-9]|2[0-3])시)*)$/.exec(group);
            if(!match)continue;
            for(const hour of match[2].split(', '))slots.push({court:Number(match[1]),time:Number(hour.slice(0,-1))});
        }
        if(!slots.length||slots.length>24)return null;
        const results=await Promise.all(slots.map(async ({court,time})=>{
            const id=['국제',date,court,time].join('_');
            const snap=await db.collection('reservations').doc(id).get({source:'server'});
            const data=snap.data();
            if(!data||data.date!==date||data.center!=='국제'||data.court!==court||data.time!==time||
               !['PENDING','BOOKED'].includes(data.status)||!/^[A-Za-z0-9_.:-]{1,200}$/.test(data.requestId??''))return null;
            const digest=await window.crypto.subtle.digest('SHA-256',new TextEncoder().encode('booking-received:'+data.requestId+':'+uid));
            const fingerprint=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
            if(fingerprint!==notice.id)return null;
            return {name:typeof data.name==='string'?data.name.slice(0,40):'',court,time,status:data.status};
        }));
        const found=results.filter(Boolean).sort((a,b)=>a.court-b.court||a.time-b.time);
        return found.length?{name:found[0].name,date,slots:found}:null;
    }
    async function openNotice(id){
        const uid=auth.currentUser?.uid;
        if(!uid||!noticeIdOk(id))return;
        const seq=++linkSequence;
        const stillCurrent=()=>seq===linkSequence&&auth.currentUser?.uid===uid;
        if($('bookingPushDialog').open)$('bookingPushDialog').close();
        showNoticeDetail('예약 알림','알림을 불러오는 중…');
        try{
            const notice=await call('detail',{id});
            if(!stillCurrent())return;
            const staff=notice.role==='admin';
            const received=staff&&notice.kind==='received';
            const refund=staff&&notice.kind==='refund_requested';
            const requested=staff&&notice.kind==='cancel_requested';
            const canceled=staff&&notice.kind==='canceled';
            if(received||refund||requested||canceled){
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
                            booking.date+' · 국제테니스장',
                            booking.name?'예약자: '+booking.name:'',
                            ...hours,
                        ].filter(Boolean).join('\n'));
                    }else{
                        showNoticeDetail('이전 예약 알림',[notice.body,'현재 같은 예약을 찾을 수 없어요. 취소되었거나 보관 기간이 지났을 수 있습니다.'].filter(Boolean).join('\n\n'));
                    }
                    return;
                }
                $('bookingNoticeDetail').close();
                if(hint){hint.textContent='';hint.hidden=true;}
                if(refund||(requested&&!('pendingCancel' in notice))){
                    const filter=$('boardRefundFilter');
                    if(filter){
                        currentBoardFilter='취소/환불';
                        document.querySelectorAll('.filter-btn').forEach(el=>el.classList.toggle('active',el===filter));
                    }
                    goTab('board');
                    if(post)showPost(notice.postId,post);
                    else if(refund)showNoticeDetail(notice.title,'이 알림에서 원래 글을 열 수 없어 취소/환불 게시판으로 이동했어요.');
                }else{
                    goTab('list');
                    if(requested&&notice.pendingCancel)openPendingCancellationNotice(notice.pendingCancel);
                    else if(received&&notice.approval)openGroupApprove(encodeURIComponent(JSON.stringify(notice.approval)));
                    else if(canceled&&notice.expiry&&typeof window.openExpiryAudit==='function')window.openExpiryAudit();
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
            showNoticeDetail(notice.title,[notice.body,notice.bank?'입금 계좌: '+notice.bank:''].filter(Boolean).join('\n'));
        }catch(error){
            if(stillCurrent()&&$('bookingNoticeDetail').open)showNoticeDetail('예약 알림',error.message);
        }
    }
    window.confirmBookingCancellationNotice=async recoveryId=>{
        if(!production()||!auth.currentUser)return;
        try{await call('confirmCancellation',{recoveryId});}catch(_){}
    };
    window.queueBookingCancelNotice=async (target)=>{
        if(!production()||!auth.currentUser)return false;
        try{return (await call('cancelRequest',target)).queued===true;}
        catch(_){return false;} // Existing manual SMS or board remains available.
    };
    window.openBookingPush=async function(){
        if(!auth.currentUser){alert('로그인 후 이용해 주세요.');return;}
        const uid=auth.currentUser.uid;
        const dlg=$('bookingPushDialog');
        if(!dlg.open)dlg.showModal();
        view=null; inboxPage=1;
        $('bookingInboxRetention').open=false;
        $('bookingPushAdmin').hidden=true;
        $('bookingPushAdminPersonal').hidden=true;
        $('bookingPushAdminProcessingStatus').textContent='';
        $('bookingPushQuietStatus').textContent='';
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
            rememberOptIn(user,true);
            status('이 기기의 알림이 켜졌어요. 테스트 알림으로 수신을 확인해 보세요.');
        }catch(e){status(e.message);}
        finally{busy=false;setButtons();}
    }
    async function disable(force=false){
        const stored=local();
        const uid=auth.currentUser?.uid;
        if(force&&stored?.uid===uid)rememberOptIn(uid,true);
        if(!stored){if(!force)rememberOptIn(uid,false);return true;}
        try{
            if(stored.uid===auth.currentUser?.uid)await call('unregister',{token:stored.token});
            // Drop the browser subscription as well when supported.
            if(sdkPromise){const {messaging}=await sdkPromise;await messaging.deleteToken().catch(()=>{});}
            localStorage.removeItem(key);
            if(!force)rememberOptIn(uid,false);
            return true;
        }catch(e){if(!force)status(e.message);return false;}
    }
    window.disconnectBookingPushBeforeLogout=()=>Promise.race([disable(true),new Promise(resolve=>setTimeout(resolve,1200))]);
    async function refreshDevice(user){
        const saved=local();
        if(!user||!production()||!pushSupported()||Notification.permission!=='granted'||
           (saved?.uid!==user.uid&&!remembered(user.uid)))return false;
        try{
            const cfg=await call('view');
            if(!cfg.ready||auth.currentUser?.uid!==user.uid)return false;
            const {messaging,reg}=await sdk();
            await navigator.serviceWorker.ready;
            const token=await messaging.getToken({serviceWorkerRegistration:reg,vapidKey:cfg.publicKey});
            if(!token||auth.currentUser?.uid!==user.uid)return;
            await call('register',{token});
            if(saved?.uid===user.uid&&token!==saved.token&&auth.currentUser?.uid===user.uid)await call('unregister',{token:saved.token}).catch(()=>{});
            if(auth.currentUser?.uid!==user.uid)return false;
            localStorage.setItem(key,JSON.stringify({token,uid:user.uid}));
            rememberOptIn(user.uid,true);
            return true;
        }catch(_){return false;}
    }
    window.addEventListener('DOMContentLoaded',()=>{
        const dialog=$('bookingPushDialog'); if(!dialog||!production())return;
        const welcome=$('bookingPushWelcome');
        $('bookingPushWelcomeOpen').onclick=()=>{
            welcome.close();
            void openBookingPush();
        };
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
            if(!start||!end||start===end){feedback.textContent='시작과 종료 시간을 서로 다르게 입력해 주세요.';return;}
            feedback.textContent='저장 중…';
            busy=true;setButtons();
            try{
                const result=await call('saveAdminQuietHours',{enabled,start,end});
                if(auth.currentUser?.uid!==uid||!view?.admin)return;
                const quiet=result.adminQuietHours;
                view={...view,adminQuietHours:quiet};
                $('bookingPushQuietEnabled').checked=quiet.enabled;
                $('bookingPushQuietStart').value=quiet.start;
                $('bookingPushQuietEnd').value=quiet.end;
                feedback.textContent=quiet.enabled?'방해 금지 시간 '+quiet.start+'~'+quiet.end+' (한국 시간)을 저장했어요.':'방해 금지 시간을 껐어요.';
            }catch(e){if(auth.currentUser?.uid===uid&&view?.admin)feedback.textContent=e.message;}
            finally{busy=false;setButtons();}
        };
        $('bookingPushReload').onclick=()=>loadInbox();
        $('bookingInboxPrevious').onclick=()=>loadInbox(inboxPage-1);
        $('bookingInboxNext').onclick=()=>loadInbox(inboxPage+1);
        $('bookingInboxPageSize').onchange=()=>loadInbox(1);
        $('bookingInboxDelete').onclick=async()=>{
            const ids=[...$('bookingPushInbox').querySelectorAll('input:checked')].map(el=>el.value);
            if(!ids.length||!confirm('선택한 알림 '+ids.length+'개를 지울까요? 예약과 게시글은 지워지지 않아요.'))return;
            $('bookingInboxDelete').disabled=true;
            try{await call('deleteInbox',{ids});await loadInbox();}
            catch(e){status(e.message);$('bookingInboxDelete').disabled=false;}
        };
        $('bookingInboxSave').onclick=async()=>{
            const days=Number($('bookingInboxDays').value),count=Number($('bookingInboxCount').value);
            if(!confirm('이 계정의 알림을 최대 '+count+'개'+(days?', '+days+'일':'')+'까지만 보관할까요? 기준을 넘은 알림은 복구할 수 없어요.'))return;
            $('bookingInboxSave').disabled=true;
            try{
                await call('saveInboxPolicy',{days,count});
                $('bookingInboxRetention').open=false;
                await loadInbox(1);
                status('보관 설정을 저장했어요. 기준을 넘은 알림은 자동으로 정리돼요.');
            }catch(e){status(e.message);}
            finally{$('bookingInboxSave').disabled=false;}
        };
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
            if(target==='1')openBookingPush();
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
        const validMember=uid=>auth.currentUser?.uid===uid&&currentUser?.uid===uid&&!isAdmin;
        const alreadyOffered=uid=>{
            try{return sessionStorage.getItem(welcomeKey)===uid;}catch(_){return false;}
        };
        let refresh=null;
        function refreshOnce(user){
            if(refresh?.uid!==user.uid)refresh={uid:user.uid,work:refreshDevice(user)};
            return refresh.work;
        }
        window.maybeOfferBookingPush=async uid=>{
            if(!uid||!validMember(uid)||alreadyOffered(uid)||offeredUid===uid||registeredHere(uid))return;
            offeredUid=uid;
            const user=auth.currentUser;
            if(pushSupported()&&Notification.permission==='granted'&&remembered(uid)){
                if(await refreshOnce(user))return; // Prior opt-in in this browser, no new permission prompt.
            }
            for(let i=0;i<24&&validMember(uid)&&['modalLogin','modalJoin'].some(id=>$(id)?.style.display==='flex');i++)
                await new Promise(resolve=>setTimeout(resolve,125));
            if(!validMember(uid)||registeredHere(uid)||pending||pendingRefund||dialog.open||
               $('bookingNoticeDetail').open||['modalLogin','modalJoin','modalView'].some(id=>$(id)?.style.display==='flex'))return;
            const supported=pushSupported();
            const blocked=window.Notification?.permission==='denied';
            $('bookingPushWelcomeText').textContent=!supported
                ?'이 브라우저에서는 푸시를 받을 수 없어요. 설치한 예약 앱이나 알림을 지원하는 브라우저에서 다시 열어 주세요.'
                :blocked?'이 기기의 알림이 차단되어 있어요. 휴대폰 또는 브라우저 설정에서 알림을 허용한 뒤, 앱의 예약 알림을 켜 주세요.'
                :'이 기기에서 가예약 접수, 예약 확정, 취소 안내를 받을 수 있어요. 알림 설정에서 이 기기 알림을 켜 주세요.';
            $('bookingPushWelcomeOpen').hidden=!supported;
            if(!welcome.open)welcome.showModal();
            try{sessionStorage.setItem(welcomeKey,uid);}catch(_){}
        };
        auth.onAuthStateChanged(user=>{
            if(!user){
                try{sessionStorage.removeItem(welcomeKey);}catch(_){}
                offeredUid=null;refresh=null;
            }
            if(account&&account!==user?.uid){
                view=null;
                $('bookingPushAdminPersonal').hidden=true;
                const hint=$('bookingAdminNoticeHint');
                if(hint){hint.textContent='';hint.hidden=true;}
                welcome.close();
                dialog.close();
                $('bookingNoticeDetail').close();
                clearPrivateRefundOnAccountChange();
                if($('modalGroupDetail')?.style.display==='flex')closeModal('modalGroupDetail');
                linkSequence++;
            }
            account=user?.uid??null;
            if(user)void refreshOnce(user);
            routeWhenSignedIn();
            if(user)void window.maybeOfferBookingPush(user.uid);
        });
    });
}());
