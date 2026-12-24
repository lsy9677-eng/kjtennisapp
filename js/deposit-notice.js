/* A member can report a transfer, but only the existing admin approval changes the booking. */
(function(){
    'use strict';
    const $=id=>document.getElementById(id);
    const requestOK=v=>typeof v==='string'&&/^req_[A-Za-z0-9_-]{5,120}$/.test(v);
    const counts={'국제':8,'능동':8,'동부':7,'원도심':4};
    const known=center=>Object.prototype.hasOwnProperty.call(counts,center);
    const slotId=(center,date,court,time)=>[center,date,court,time].join('_');
    const validSlotId=id=>{
        const m=typeof id==='string'&&/^(국제|능동|동부|원도심)_(\d{4}-\d{2}-\d{2})_([1-8])_([0-9]|1[0-9]|2[0-3])$/.exec(id);
        return !!m&&Number(m[3])<=counts[m[1]];
    };
    const venueLabel=center=>center==='국제'?'장유국제테니스장':center+'테니스장';
    const validDate=v=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v)&&Number.isFinite(Date.parse(v+'T00:00:00+09:00'));
    const startOf=d=>Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00');
    const amountOK=v=>Number.isSafeInteger(v)&&v>0&&v<=100000000;
    const epoch=at=>at?.toMillis?.()??0;
    const kst=new Intl.DateTimeFormat('ko-KR',{timeZone:'Asia/Seoul',month:'long',day:'numeric',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
    const semanticallySame=(d,seed)=>d.uid===seed.uid&&d.center===seed.center&&d.date===seed.date&&epoch(d.at)===epoch(seed.at)&&d.requestId===seed.requestId;
    const isLive=(id,d,now=Date.now())=>d?.status==='PENDING'&&known(d.center)&&d.paymentUid==='TRANSFER'&&d.actorRole==='USER'&&
        d.source==='WEB_APP_V10'&&requestOK(d.requestId)&&typeof d.uid==='string'&&d.uid.length>0&&validDate(d.date)&&
        Number.isInteger(d.court)&&d.court>=1&&d.court<=counts[d.center]&&Number.isInteger(d.time)&&d.time>=0&&d.time<=23&&
        id===slotId(d.center,d.date,d.court,d.time)&&epoch(d.at)>0&&startOf(d)>now;
    const activeUser=()=>auth.currentUser?.uid;
    const getMember=uid=>uid&&uid===activeUser()&&currentUser?.uid===uid&&!isAdmin;
    const noticeKey='kj-pending-deposit-admin-link-v1';
    let adminLink=null, linkBusy=false, previewEpoch=0, bannerEpoch=0, lastCheck=null, preview=null;
    let receiptUid=null, receiptKeys=new Set(), bannerGroups=new Map();
    let reminderDialog=null, reminderTimer=null, seenUid=null, seenGroups=new Set();
    const clientReportKey=d=>d.requestId+':'+d.at?.seconds+':'+d.at?.nanoseconds;
    function ownerReceipts(uid){
        if(receiptUid!==uid){receiptUid=uid;receiptKeys=new Set();}
        return receiptKeys;
    }
    async function refreshReceipts(uid){
        const known=ownerReceipts(uid);
        try{
            const result=await window.readBookingDepositReports?.();
            if(getMember(uid)&&receiptUid===uid&&Array.isArray(result?.keys))
                for(const key of result.keys)if(typeof key==='string')known.add(key);
        }catch(_){} // A failed read cannot erase confirmed receipts in this session.
        return known;
    }
    const reportText='관리자에게 입금 확인을 요청했어요. 아직 승인된 것은 아니에요.';
    function stopReminderTimer(){
        if(reminderTimer!==null)clearTimeout(reminderTimer);
        reminderTimer=null;
    }
    function shownGroups(uid){
        if(seenUid===uid)return seenGroups;
        seenUid=uid;seenGroups=new Set();
        try {
            const stored=JSON.parse(sessionStorage.getItem('kj-deposit-reminder:'+uid));
            if(Array.isArray(stored))seenGroups=new Set(stored.filter(key=>typeof key==='string').slice(-80));
        } catch(_) {}
        return seenGroups;
    }
    function createReminderDialog(){
        const panel=$('memberDepositBanner');
        if(!panel)return;
        const dialog=document.createElement('dialog');
        if(typeof dialog.showModal!=='function')return;
        dialog.id='memberDepositReminder';
        dialog.setAttribute('aria-labelledby','memberDepositReminderTitle');
        dialog.style.cssText='width:min(400px,calc(100% - 28px));max-height:calc(100dvh - 28px);padding:0;border:0;border-radius:16px;background:var(--court-panel,#fff);color:var(--court-ink,#172238);';
        const title=panel.querySelector('strong');
        title.id='memberDepositReminderTitle';
        panel.style.margin='0';
        panel.style.border='0';
        const later=document.createElement('button');
        later.type='button';later.className='account-secondary';
        later.textContent='나중에';later.autofocus=true;
        later.onclick=()=>dialog.close();
        panel.append(later);
        dialog.append(panel);
        document.body.append(dialog);
        panel.hidden=false;
        reminderDialog=dialog;
    }
    function canOpenReminder(){
        return document.visibilityState==='visible'&&$('view-res')?.classList.contains('active')&&
            (typeof selected==='undefined'||!selected.length)&&
            !document.querySelector('dialog[open],#bookingResultDialog')&&
            !Array.from(document.querySelectorAll('.modal-mask')).some(node=>getComputedStyle(node).display!=='none');
    }
    function renderBanner(uid,attempt=0){
        if(!getMember(uid)||!reminderDialog)return;
        stopReminderTimer();
        const groups=[...bannerGroups].filter(([key])=>!ownerReceipts(uid).has(key));
        if(!groups.length){
            if(reminderDialog.open)reminderDialog.close();
            return;
        }
        const button=$('memberDepositBannerOpen');
        button.onclick=()=>{
            reminderDialog.close();
            if(groups.length===1)void window.openMemberDepositNotice(groups[0][1]);
            else openMyResList();
        };
        button.textContent=groups.length===1?'입금 완료 알리기':'내 예약에서 선택';
        const seen=shownGroups(uid);
        if(reminderDialog.open||groups.every(([key])=>seen.has(key)))return;
        if(!canOpenReminder()){
            if(attempt<10&&document.visibilityState==='visible'&&$('view-res')?.classList.contains('active')){
                reminderTimer=setTimeout(()=>renderBanner(uid,attempt+1),1000);
            }
            return;
        }
        // No report is sent by opening or closing the reminder. Only the existing
        // amount confirmation in the report form can send an admin notice.
        reminderDialog.showModal();
        for(const [key] of groups)seen.add(key);
        try{sessionStorage.setItem('kj-deposit-reminder:'+uid,JSON.stringify([...seen].slice(-80)));}catch(_){}
    }
    async function fingerprint(d){
        const original=JSON.stringify(['kj-deposit',...(d.center==='국제'?[]:[d.center]),d.requestId,d.uid,epoch(d.at),d.date,d.court,d.time]);
        const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(original));
        return Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join('').slice(0,32);
    }
    function parseLink(value){
        const m=/^(?:(국제|능동|동부|원도심)\.)?(\d{4}-\d{2}-\d{2})\.([1-8])\.([0-9]|1[0-9]|2[0-3])\.([a-f0-9]{32})$/.exec(value||'');
        const center=m?.[1]||'국제';
        return m&&validDate(m[2])&&Number(m[3])<=counts[center]?{center,date:m[2],court:Number(m[3]),time:Number(m[4]),tag:m[5]}:null;
    }
    const encodeLink=async d=>location.origin+'/#deposit='+encodeURIComponent([...(d.center==='국제'?[]:[d.center]),d.date,d.court,d.time,await fingerprint(d)].join('.'));
    function captureLink(){
        if(!location.hash.startsWith('#deposit='))return;
        let raw;try{raw=decodeURIComponent(location.hash.slice(9));}catch(_){raw='';}
        adminLink=parseLink(raw);
        try{
            if(adminLink)sessionStorage.setItem(noticeKey,raw);
            else sessionStorage.removeItem(noticeKey);
            const url=new URL(location.href);url.hash='';history.replaceState(history.state,'',url);
        }catch(_){}
    }
    function renderAdminStatus(text){
        const el=$('depositLinkStatus');
        $('depositLinkStatusText').textContent=text;
        if(!el.open)el.showModal();
    }
    const cleanName=v=>typeof v==='string'?v.replace(/[\u0000-\u001f\u007f]/g,' ').trim().slice(0,40):'';
    async function fetchGroup(seed){
        const docs=await db.collection('reservations').where('requestId','==',seed.requestId).limit(25).get({source:'server'});
        if(docs.size>24)throw Error('예약을 정확히 확인할 수 없어요. 예약현황에서 확인해 주세요.');
        return docs.docs.map(doc=>({id:doc.id,d:doc.data()}))
            .filter(({id,d})=>isLive(id,d)&&semanticallySame(d,seed))
            .sort((a,b)=>a.d.court-b.d.court||a.d.time-b.d.time);
    }
    async function openAdminLink(uid){
        if(!adminLink||linkBusy||uid!==activeUser()||currentUser?.uid!==uid)return;
        linkBusy=true;
        const link=adminLink;
        const still=()=>activeUser()===uid&&currentUser?.uid===uid&&adminLink===link;
        try{
            const actor=(await db.collection('users').doc(uid).get({source:'server'})).data();
            if(!still())return;
            adminLink=null;
            try{sessionStorage.removeItem(noticeKey);}catch(_){}
            if(actor?.isAdmin!==true||!isAdmin||(typeof canManageVenue==='function'&&!canManageVenue(link.center))){renderAdminStatus('관리자 계정에서만 이 예약 승인 링크를 열 수 있어요.');return;}
            renderAdminStatus('해당 가예약을 확인하고 있어요…');
            const anchor=slotId(link.center,link.date,link.court,link.time);
            const seed=(await db.collection('reservations').doc(anchor).get({source:'server'})).data();
            const current=()=>activeUser()===uid&&isAdmin&&$('depositLinkStatus').open;
            if(!current())return;
            if(!seed||seed.center!==link.center||seed.date!==link.date||seed.court!==link.court||seed.time!==link.time||!requestOK(seed.requestId)||await fingerprint(seed)!==link.tag){
                if(current())renderAdminStatus('원래 가예약을 찾을 수 없어요. 같은 시간에 다시 들어온 다른 예약은 열지 않습니다.');
                return;
            }
            const found=await fetchGroup(seed);
            if(!current())return;
            if(!found.length){renderAdminStatus('현재 승인할 수 있는 가예약이 없어요. 이미 확정·취소되었거나 이용 시간이 지났을 수 있습니다.');return;}
            $('depositLinkStatus').close();
            for(const id of ['modalLogin','modalSet','modalUserSettings'])if($(id)?.style.display==='flex')closeModal(id);
            goTab('list');
            openGroupApprove(encodeURIComponent(JSON.stringify({
                name:cleanName(seed.name),phone:typeof seed.phone==='string'?seed.phone:'',date:seed.date,center:seed.center,
                details:found.map(({id,d})=>({id,court:d.court,time:d.time,approvalIdentity:reservationApprovalIdentity(d)})),
            })));
            const hint=$('depositApproverHint');
            if(hint)hint.hidden=false;
        }catch(_){
            if(activeUser()===uid)renderAdminStatus('예약을 불러오지 못했어요. 문자 링크를 다시 열거나 예약현황에서 확인해 주세요.');
        }finally{
            linkBusy=false;
            if(adminLink&&adminLink!==link&&activeUser()&&currentUser?.uid===activeUser())void openAdminLink(activeUser());
        }
    }
    async function copy(text){
        try{if(navigator.clipboard?.writeText){await navigator.clipboard.writeText(text);return true;}}catch(_){}
        const el=document.createElement('textarea');
        el.value=text;el.style.position='fixed';el.style.opacity='0';
        (document.querySelector('dialog[open]')||document.body).append(el);
        el.select();
        try{return document.execCommand('copy');}catch(_){return false;}finally{el.remove();}
    }
    window.copyBookingReceiptAccount=async (number,output)=>{
        if(!number)return;
        output.textContent=await copy(number)?'계좌번호를 복사했어요.':'계좌번호를 길게 눌러 복사해 주세요.';
    };
    function formatBody(item,amount){
        return ['['+venueLabel(item.center||'국제')+' 입금 완료 알림]','예약자: '+item.name,'예약일: '+item.date,
            '예약: '+item.schedule,'입금액(회원 신고): '+amount.toLocaleString('ko-KR')+'원',
            '입금 내역 확인 후 승인해 주세요.','해당 예약 열기: '+item.link].join('\n');
    }
    function renderPreview(){
        const v=Number($('depositAmount').value);
        const ready=preview&&preview.uid===activeUser()&&amountOK(v);
        const text=ready?formatBody(preview,v):'';
        $('depositMessageBody').value=text;
        $('depositCopyText').disabled=!ready;
        $('depositOpenSms').disabled=!ready||!preview?.phone;
        $('depositReportSend').disabled=!ready||preview?.reported||preview?.reporting;
        $('depositReportSend').textContent=preview?.reporting?'관리자에게 알리는 중…':preview?.reported?'입금 확인 요청 완료':'입금 완료 알리기';
    }
    const itemSmsHelp=reported=>reported?'문자 앱에서 내용을 확인하고 직접 보내 주세요.':
        '문자는 휴대폰에서 직접 보내고, 홈 안내를 없애려면 돌아와 ‘입금 완료 알리기’를 눌러 주세요.';
    window.isMemberDepositSlot=(id,d)=>getMember(d?.uid)&&isLive(id,d);
    window.openMemberDepositNotice=async id=>{
        const uid=activeUser();
        if(!getMember(uid)||!validSlotId(id))return;
        const seq=++previewEpoch;
        const dialog=$('depositNotice');
        preview=null;
        $('depositAmount').value='';$('depositMessageBody').value='';
        $('depositNoticeDetails').textContent='';
        $('depositNoticeDeadline').hidden=true;
        $('depositNoticeStatus').textContent='본인의 가예약을 확인하고 있어요…';
        renderPreview();
        if(!dialog.open)dialog.showModal();
        const still=()=>seq===previewEpoch&&getMember(uid)&&dialog.open;
        try{
            const seed=(await db.collection('reservations').doc(id).get({source:'server'})).data();
            if(!still())return;
            if(!isLive(id,seed)||seed.uid!==uid)throw Error('이 가예약은 이미 처리되었거나 이용 시간이 지났어요. 내 예약을 다시 확인해 주세요.');
            const found=await fetchGroup(seed);
            if(!still())return;
            if(!found.some(row=>row.id===id))throw Error('가예약 상태가 바뀌었어요. 내 예약에서 다시 확인해 주세요.');
            const schedule=formatCourtTimeSummary(found.map(({d})=>({court:d.court,time:d.time})));
            const link=await encodeLink(seed);
            let phone='';
            if(typeof getAdminPhoneNumber==='function')phone=await getAdminPhoneNumber(seed.center);
            else {
                if(typeof loadConfig==='function')await loadConfig().catch(()=>{});
                const paymentPolicy=typeof getVenuePolicy==='function'?getVenuePolicy(seed.center):{adminPhone:admPh};
                phone=String(paymentPolicy.adminPhone||'').replace(/[^0-9]/g,'');
            }
            if(!still())return;
            const validPhone=/^01[016789][0-9]{7,8}$/.test(phone)&&!/^0100+$/.test(phone);
            const original=found.length===seed.requestSlotCount&&amountOK(seed.transferQuoteWon)&&found.every(({d})=>d.transferQuoteWon===seed.transferQuoteWon);
            const key=clientReportKey(seed);
            preview={uid,name:cleanName(seed.name)||'예약 회원',center:seed.center,date:seed.date,schedule,link,phone:validPhone?phone:'',
                key,reported:ownerReceipts(uid).has(key),reporting:false,anchor:id,requestId:seed.requestId,
                seconds:seed.at.seconds,nanos:seed.at.nanoseconds};
            $('depositNoticeDetails').textContent=venueLabel(seed.center)+' · '+seed.date+' · '+schedule;
            $('depositAmount').value=original?String(seed.transferQuoteWon):'';
            if(seed.expiryConsentRequestId===seed.requestId&&typeof loadTransferExpiryTerms==='function'&&typeof myResApprovalDeadline==='function'){
                void (async()=>{
                    try{
                        const terms=await loadTransferExpiryTerms({forMyReservations:true,center:seed.center});
                        if(!still())return;
                        const due=myResApprovalDeadline(found,terms);
                        if(!due)return;
                        const deadline=$('depositNoticeDeadline');
                        deadline.textContent='안내된 승인 기한: '+kst.format(due)+' (한국시간). 입금 완료를 알려도 자동취소가 중단되지는 않아요.';
                        deadline.hidden=false;
                    }catch(_){} // No valid policy, no deadline.
                })();
            }
            $('depositNoticeStatus').textContent=preview.reported?reportText:
                original?'실제 이체한 금액을 확인해 주세요.':'실제로 이체한 금액을 입력해 주세요.';
            renderPreview();
            const saved=await refreshReceipts(uid);
            if(still()&&saved.has(key)){
                preview.reported=true;
                $('depositNoticeStatus').textContent=reportText;
                renderPreview();
            }
        }catch(e){if(still())$('depositNoticeStatus').textContent=e.message||'예약을 확인하지 못했어요.';}
    };
    window.refreshMemberDepositBanner=async function(uid=activeUser(),force=false){
        if(!reminderDialog)return;
        if(!getMember(uid)){
            stopReminderTimer();
            if(reminderDialog.open)reminderDialog.close();
            return;
        }
        if(!force&&lastCheck?.uid===uid&&Date.now()-lastCheck.at<8000)return;
        lastCheck={uid,at:Date.now()};
        const seq=++bannerEpoch;
        try{
            const snap=await db.collection('reservations').where('uid','==',uid).where('status','==','PENDING')
                .where('paymentUid','==','TRANSFER').limit(40).get({source:'server'});
            if(seq!==bannerEpoch||!getMember(uid))return;
            const groups=new Map();
            snap.docs.forEach(doc=>{
                const d=doc.data();
                if(isLive(doc.id,d)&&d.uid===uid&&!groups.has(clientReportKey(d)))groups.set(clientReportKey(d),doc.id);
            });
            if(groups.size)await refreshReceipts(uid);
            if(seq!==bannerEpoch||!getMember(uid))return;
            bannerGroups=groups;
            renderBanner(uid);
        }catch(_){if(seq===bannerEpoch)stopReminderTimer();}
    };
    window.onDepositProfileReady=uid=>{
        if(adminLink)void openAdminLink(uid);
        else void window.refreshMemberDepositBanner(uid);
    };
    window.addEventListener('DOMContentLoaded',()=>{
        if(!$('depositNotice')||APP_ENV.mode==='blocked')return;
        try{adminLink=parseLink(sessionStorage.getItem(noticeKey));}catch(_){}
        captureLink();
        createReminderDialog();
        $('depositAmount').addEventListener('input',renderPreview);
        $('depositCopyText').onclick=async()=>{
            const copied=await copy($('depositMessageBody').value);
            if($('depositNotice').open)$('depositNoticeStatus').textContent=copied?'문자 본문을 복사했어요.':'본문을 길게 눌러 복사해 주세요.';
        };
        $('depositReportSend').onclick=async()=>{
            const item=preview,amount=Number($('depositAmount').value);
            if(!item||!getMember(item.uid)||$('depositReportSend').disabled||!amountOK(amount))return;
            const active=()=>preview===item&&getMember(item.uid)&&$('depositNotice').open;
            item.reporting=true;renderPreview();
            $('depositNoticeStatus').textContent='관리자에게 입금 확인을 요청하고 있어요…';
            try{
                const input={anchor:item.anchor,requestId:item.requestId,seconds:item.seconds,nanos:item.nanos,amount};
                const result=APP_ENV.isDevelopment?{received:true,key:item.key,push:true}:await window.sendBookingDepositReport?.(input);
                if(!result?.received||result.key!==item.key)throw Error('입금 확인 요청이 접수되지 않았어요. 다시 시도하거나 문자로 알려 주세요.');
                if(!getMember(item.uid))return;
                ownerReceipts(item.uid).add(item.key);
                item.reported=true;
                window.updateMyReservationDepositReceipt?.(item.uid,item.key);
                renderBanner(item.uid); // Do not offer this reservation again after its report.
                if(active())$('depositNoticeStatus').textContent=result.push===false?
                    '관리자 알림함에 요청을 남겼어요. 관리자 푸시가 꺼져 있어 필요하면 문자로도 알려 주세요.':reportText;
                void window.refreshMemberDepositBanner(item.uid,true);
            }catch(e){
                if(active())$('depositNoticeStatus').textContent=e.message||'관리자에게 알리지 못했어요. 다시 시도해 주세요.';
            }finally{
                item.reporting=false;
                if(active())renderPreview();
            }
        };
        $('depositOpenSms').onclick=()=>{
            if(!preview||!getMember(preview.uid)||$('depositOpenSms').disabled)return;
            const body=$('depositMessageBody').value;
            const sep=/iphone|ipad|ipod/i.test(navigator.userAgent)?'&':'?';
            const href='sms:'+preview.phone+sep+'body='+encodeURIComponent(body);
            $('depositNoticeStatus').textContent=itemSmsHelp(preview.reported);
            if(APP_ENV.isDevelopment)devEffect('deposit-sms-mock',href);
            else location.href=href;
        };
        function fromLink(){
            const uid=activeUser();
            if(!adminLink)return;
            if(!uid){openModal('modalLogin');return;}
            if(currentUser?.uid===uid)void openAdminLink(uid);
        }
        auth.onAuthStateChanged(user=>{
            previewEpoch++;preview=null;
            $('depositNotice').close();$('depositLinkStatus').close();
            bannerEpoch++;lastCheck=null;stopReminderTimer();
            if(reminderDialog?.open)reminderDialog.close();
            if(receiptUid!==user?.uid){receiptUid=user?.uid||null;receiptKeys=new Set();bannerGroups=new Map();}
            if(user&&currentUser?.uid===user.uid)window.onDepositProfileReady(user.uid);
            if(!user)fromLink();
        });
        window.addEventListener('hashchange',()=>{captureLink();fromLink();});
        window.addEventListener('pageshow',()=>{if(document.visibilityState==='visible')void window.refreshMemberDepositBanner();});
        document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')void window.refreshMemberDepositBanner();});
    });
}());
