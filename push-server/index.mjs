import {initializeApp} from 'firebase-admin/app';
import {getAuth} from 'firebase-admin/auth';
import {FieldPath,FieldValue,Timestamp,getFirestore} from 'firebase-admin/firestore';
import {getMessaging} from 'firebase-admin/messaging';
import {defineBoolean,defineString} from 'firebase-functions/params';
import {onCall,HttpsError} from 'firebase-functions/v2/https';
import {onDocumentWritten,onDocumentCreated} from 'firebase-functions/v2/firestore';
import {onSchedule} from 'firebase-functions/v2/scheduler';
import {bankForVenue,bankForReceivedNotice,knownVenue,venueName,validVenueSlotId,venueForSlotId,managedVenueIds,effectiveExpiryPolicy,idHash,normalizeSettings,changeSettings,pendingGroup,planNotices,safeLine,cancellationSlot,depositReportKey,depositReportGroup,planDepositNotices,depositReportApproval,depositReviewCandidates,depositReviewDeadline,depositReviewRows,depositReviewApproval,activeDepositReports,expiryCancellation,adminProcessingEnabled,parseQuietHours,quietHoursFrom,isQuietAt,planCancellation,planGroupedCancellation,approvalTarget,approvalStamp,approvedSlot,planApproval,refundBookingSlots,refundBookingSummary,verifiedRefundAccount,readPriorRefundAccount,refundPublicVenue,refundBoardVenueAllowed,refundPostVenue,validRefundSelection} from './core.mjs';
initializeApp();
const db=getFirestore();
const region='asia-northeast3';
const APP='https://tenniskj-app.pages.dev/';
const opt={region,timeoutSeconds:45,maxInstances:3};
const readyFlag=defineBoolean('BOOKING_PUSH_ARMED',{default:false});
const vapid=defineString('BOOKING_PUSH_PUBLIC_VAPID_KEY',{default:''});
const DEFAULT_TTL=30*60*1000;
const settingsRef=db.doc('_bookingNoticeControl/settings');
const phones=db.collection('_bookingNoticeDevices');
const jobs=db.collection('_bookingNoticeOutbox');
const seen=db.collection('_bookingNoticeEvents');
const noticeUsers=db.collection('_bookingNoticeUsers');
const depositReports=db.collection('_bookingDepositReports');
const inboxFor=uid=>noticeUsers.doc(uid).collection('inbox');
const inboxPolicy=d=>({
    count:[10,20,50,100].includes(d?.count)?d.count:100,
    days:[0,7,30,90].includes(d?.days)?d.days:0,
});
const dayMs=86400000;
// Existing retained history stays available without being retroactively marked unread.
const inboxUnreadSince=Date.parse('2026-12-07T07:22:00Z');
const unreadNotice=item=>Number.isFinite(item.bookingAt)&&item.bookingAt>=inboxUnreadSince&&!item.readAt;
const canShowNotice=(item,admin,cutoff,scope=['국제'])=>(item.role!=='admin'||(admin&&withinScope(scope,noticeCenters(item))))&&(item.bookingAt||0)>=cutoff;
const inboxOrder=uid=>inboxFor(uid).orderBy('bookingAt','desc');
async function trimInbox(uid,known){
    const policy=known||inboxPolicy((await noticeUsers.doc(uid).get()).data());
    const cutoff=policy.days?Date.now()-policy.days*dayMs:0;
    // A bounded batch protects the reservation workload on the shared scheduler.
    const old=await inboxOrder(uid).offset(policy.count).limit(150).get();
    const aged=cutoff?await inboxFor(uid).where('bookingAt','<',cutoff).orderBy('bookingAt').limit(150).get():null;
    const refs=new Map([...old.docs,...(aged?.docs||[])].map(d=>[d.id,d.ref]));
    if(!refs.size)return false;
    const batch=db.batch();
    for(const ref of refs.values())batch.delete(ref);
    await batch.commit();
    return old.size===150||aged?.size===150;
}
async function trimDueInboxes(){
    const now=Date.now();
    const due=await noticeUsers.where('cleanupAt','<=',now).orderBy('cleanupAt').limit(20).get();
    const start=Date.now();
    for(const item of due.docs){
        if(Date.now()-start>15000)break;
        try{
            const previous=item.data();
            const more=await trimInbox(item.id,inboxPolicy(previous));
            await db.runTransaction(async tx=>{
                const fresh=(await tx.get(item.ref)).data();
                if(!fresh||fresh.cleanupAt!==previous.cleanupAt)return;
                tx.update(item.ref,{cleanupAt:fresh.days||more?Date.now()+(more?300000:3600000):FieldValue.delete()});
            });
        }catch{ /* One user's housekeeping must not block reservation delivery. */ }
    }
}
const ready=()=>readyFlag.value() && /^[A-Za-z0-9_-]{87}$/.test(vapid.value());
const tokenOk=t=>typeof t==='string'&&/^[A-Za-z0-9:_-]{20,512}$/.test(t);
const testDelay=30_000;
const refundPosts=db.collection('_privateRefundPosts');
const refundAccountPointers=db.collection('_privateRefundAccountPointers');
const publicPosts=db.collection('posts');
const postIdOk=id=>typeof id==='string'&&/^[A-Za-z0-9]{20}$/.test(id);
const noticeIdOk=id=>typeof id==='string'&&/^[0-9a-f]{64}$/.test(id);
const sendOptions=(t,body,tag,title,id)=>({
  token:t,
  ...(noticeIdOk(id)?{data:{bookingNoticeId:id}}:{}),
  webpush:{headers:{TTL:'1800'},notification:{title,body,tag,icon:APP+'abc-192.png',badge:APP+'notification-badge.png'},
      fcmOptions:{link:APP+'?notice='+(noticeIdOk(id)?id:'1')}},
});
const invalidToken=e=>['messaging/registration-token-not-registered','messaging/invalid-registration-token'].includes(e?.code);
async function adminRole(uid) {
    return (await db.collection('users').doc(uid).get()).data()?.isAdmin===true;
}
let developerRecord={uid:'',until:0};
async function developerUid(){
    if(developerRecord.until>Date.now())return developerRecord.uid;
    try{
        const user=await getAuth().getUserByEmail('canyone2@korea.com');
        developerRecord={uid:user.uid,until:Date.now()+300000};
    }catch(_){developerRecord={uid:'',until:Date.now()+30000};}
    return developerRecord.uid;
}
async function adminScope(uid){
    const p=(await db.collection('users').doc(uid).get()).data();
    return managedVenueIds(p,uid===await developerUid());
}
const noticeCenters=item=>Array.isArray(item?.centers)&&item.centers.length?item.centers:[item?.center||'국제'];
const withinScope=(scope,centers)=>centers.every(center=>scope.includes(center));
async function scopedAdminDocs(docs,centers){
    const owner=await developerUid();
    return docs.filter(d=>withinScope(managedVenueIds(d.data(),d.id===owner),centers));
}

export const bookingPushSettings = onCall({...opt,cors:[APP.slice(0,-1)]},async req=>{
    const uid=req.auth?.uid, data=req.data??{};
    if(!uid)throw new HttpsError('unauthenticated','로그인 후 이용해 주세요.');
    switch(data.action){
    case 'view': {
        const admin=await adminRole(uid);
        if(!admin)return {ready:ready(),publicKey:ready()?vapid.value():'',admin};
        const [settings,profile]=await db.getAll(settingsRef,noticeUsers.doc(uid));
        return {ready:ready(),publicKey:ready()?vapid.value():'',admin,
            settings:normalizeSettings(settings.data()),adminProcessingNotices:adminProcessingEnabled(profile.data()),
            adminQuietHours:quietHoursFrom(profile.data())};
    }
    case 'saveAdminProcessingNotices': {
        if(typeof data.enabled!=='boolean')throw new HttpsError('invalid-argument','관리자 처리 알림 설정을 확인해 주세요.');
        return db.runTransaction(async tx=>{
            const admin=await tx.get(db.collection('users').doc(uid));
            if(admin.data()?.isAdmin!==true)throw new HttpsError('permission-denied','관리자만 저장할 수 있습니다.');
            tx.set(noticeUsers.doc(uid),{adminProcessingNotices:data.enabled},{merge:true});
            return {adminProcessingNotices:data.enabled};
        });
    }
    case 'saveAdminQuietHours': {
        const quiet=parseQuietHours(data);
        if(!quiet)throw new HttpsError('invalid-argument','시작과 종료 시간을 서로 다르게 입력해 주세요.');
        return db.runTransaction(async tx=>{
            const admin=await tx.get(db.collection('users').doc(uid));
            if(admin.data()?.isAdmin!==true)throw new HttpsError('permission-denied','관리자만 저장할 수 있습니다.');
            tx.set(noticeUsers.doc(uid),{adminQuietHours:quiet},{merge:true});
            return {adminQuietHours:quiet};
        });
    }
    case 'config': {
        const profile=(await db.collection('users').doc(uid).get()).data();
        const global=(await db.collection('settings').doc('global').get()).data()||{};
        const extraOpen=['능동','동부','원도심'].some(c=>global.centerVisibility?.[c]===true&&global.centerPublicationApprovals?.[c]===true);
        if(!profile?.isAdmin || (uid!==await developerUid() && (extraOpen||Object.hasOwn(profile,'managedCenters'))))throw new HttpsError('permission-denied','관리자만 저장할 수 있습니다.');
        if((data.member===true||data.admin===true)&&!ready())throw new HttpsError('failed-precondition','푸시 서버 준비 후 켤 수 있습니다.');
        return db.runTransaction(async tx=>{
            const snap=await tx.get(settingsRef);
            let next;
            try {next=changeSettings(snap.data(),data,Date.now());}
            catch {throw new HttpsError('invalid-argument','알림 문구는 60자 이내로 입력하세요.');}
            tx.set(settingsRef,{...next,updatedBy:uid,updatedAt:FieldValue.serverTimestamp()});
            return next;
        });
    }
    case 'register': {
        if(!ready())throw new HttpsError('failed-precondition','푸시 서버 준비 중입니다.');
        if(!tokenOk(data.token))throw new HttpsError('invalid-argument','기기 등록값이 유효하지 않습니다.');
        const ref=phones.doc(idHash(data.token));
        await db.runTransaction(async tx=>{
            const existing=await tx.get(ref);
            if (existing.data()?.uid!==uid) {
                const devices=await tx.get(phones.where('uid','==',uid).limit(8));
                if(devices.size>=8)throw new HttpsError('resource-exhausted','등록 기기가 많습니다. 이전 기기 등록을 먼저 해제해 주세요.');
            }
            tx.set(ref,{uid,token:data.token,lastSeenMs:Date.now(),
                lastTestAt:existing.data()?.uid===uid ? existing.data().lastTestAt??null : null});
        });
        return {registered:true};
    }
    case 'unregister': {
        if(!tokenOk(data.token))throw new HttpsError('invalid-argument','기기 등록값이 유효하지 않습니다.');
        const ref=phones.doc(idHash(data.token));
        await db.runTransaction(async tx=>{
            if((await tx.get(ref)).data()?.uid===uid)tx.delete(ref);
        });
        return {registered:false};
    }
    case 'test': {
        if(!ready())throw new HttpsError('failed-precondition','푸시 서버 준비 중입니다.');
        if(!tokenOk(data.token))throw new HttpsError('invalid-argument','이 기기에서 먼저 알림을 켜 주세요.');
        const ref=phones.doc(idHash(data.token));
        await db.runTransaction(async tx=>{
            const d=(await tx.get(ref)).data();
            if(d?.uid!==uid)throw new HttpsError('permission-denied','이 기기에서 먼저 알림을 켜 주세요.');
            if((d.lastTestAt||0)>Date.now()-testDelay)throw new HttpsError('resource-exhausted','30초 후 다시 시도해 주세요.');
            tx.update(ref,{lastTestAt:Date.now()});
        });
        try{await getMessaging().send(sendOptions(data.token,'이 알림이 보이면 이 기기의 앱 알림이 작동합니다.','kjtennis-push-test','국제테니스장 테스트 알림'));}
        catch(e){
            if(invalidToken(e))await db.runTransaction(async tx=>{if((await tx.get(ref)).data()?.uid===uid)tx.delete(ref);});
            throw new HttpsError('unavailable','테스트 알림을 보낼 수 없습니다. 이 기기 등록을 확인해 주세요.');
        }
        return {accepted:true};
    }
    case 'memberPasswordResetTarget': {
        if(!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 이용할 수 있어요.');
        const targetUid=data.targetUid;
        if(typeof targetUid!=='string'||!/^[A-Za-z0-9_.:@-]{1,128}$/.test(targetUid))
            throw new HttpsError('invalid-argument','회원 목록에서 대상을 다시 선택해 주세요.');
        const profile=(await db.collection('users').doc(targetUid).get()).data();
        if(!profile||(targetUid!==uid&&profile.isAdmin===true))
            throw new HttpsError('failed-precondition','관리자 계정은 본인 로그인 화면에서 재설정해 주세요.');
        let user;
        try { user=await getAuth().getUser(targetUid); }
        catch(error) {
            if(error?.code==='auth/user-not-found')
                throw new HttpsError('not-found','사용 가능한 로그인 계정을 찾지 못했어요.');
            throw new HttpsError('unavailable','로그인 계정 정보를 확인하지 못했어요.');
        }
        if(!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 이용할 수 있어요.');
        const email=user.email;
        if(user.disabled||typeof email!=='string'||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||
            !user.providerData?.some(p=>p.providerId==='password'&&p.email?.toLowerCase()===email.toLowerCase()))
            throw new HttpsError('failed-precondition','이메일·비밀번호로 로그인하는 회원만 재설정할 수 있어요. 소셜 로그인은 해당 서비스에서 관리해 주세요.');
        const [local,domain]=email.split('@');
        // Confirm against Authentication, never an editable contact address.
        return {email,maskedEmail:local[0]+'***@'+domain};
    }
    case 'lastRefundAccount': {
        const pointer=(await refundAccountPointers.doc(uid).get()).data();
        if(postIdOk(pointer?.postId)){
            const post=(await refundPosts.doc(pointer.postId).get()).data();
            if(post?.uid===uid){
                const account=readPriorRefundAccount(post.content,post.refundAccount);
                if(account)return {account};
            }
        }
        // The only query key is the authenticated UID. Read a bound of private posts,
        // never profile or public board entries, and do not use a partly sampled history.
        const limit=51;
        const snap=await refundPosts.where('uid','==',uid).limit(limit).select('uid','at','content','refundAccount').get();
        if(snap.size>=limit)return {account:null};
        const history=snap.docs.map(doc=>doc.data()).filter(post=>post.uid===uid&&typeof post.at?.toMillis==='function');
        history.sort((a,b)=>b.at.toMillis()-a.at.toMillis());
        for(const post of history){
            const account=readPriorRefundAccount(post.content,post.refundAccount);
            if(account)return {account};
        }
        return {account:null};
    }
    case 'refundBoardPage': {
        const {center,cursor}=data;
        const size=[20,50,100].includes(data.size)?data.size:20;
        const [profileSnap,globalSnap]=await db.getAll(db.collection('users').doc(uid),db.collection('settings').doc('global'));
        if(!profileSnap.exists||!refundBoardVenueAllowed(globalSnap.data(),profileSnap.data(),center))
            throw new HttpsError('permission-denied','이 구장의 취소/환불 게시판을 이용할 수 없어요.');
        let after=cursor??null;
        const dateOnly=v=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v);
        const validCursor=c=>c&&(dateOnly(c.dateOnly)||(Number.isInteger(c.seconds)&&c.seconds>=0&&Number.isInteger(c.nanoseconds)&&c.nanoseconds>=0&&c.nanoseconds<1e9))&&typeof c.id==='string'&&c.id.length>0&&c.id.length<=1500&&!c.id.includes('/');
        if(after&&!validCursor(after))throw new HttpsError('invalid-argument','게시판을 새로고침해 주세요.');
        const rows=[];
        let next=null;
        // Bounded scan uses the existing category/at index and checks only the
        // private venue field. No account, name, text or UID crosses this API.
        // Cursor tracks the last scanned document, not only the last match.
        for(let round=0;round<4;round++){
            let q=publicPosts.where('category','==','취소/환불').orderBy('at','desc').orderBy(FieldPath.documentId(),'desc').limit(100);
            if(after)q=q.startAfter(after.dateOnly||new Timestamp(after.seconds,after.nanoseconds),after.id);
            const snap=await q.select('privateRefund','center','cancelCenter','at','isNotice').get();
            if(snap.empty){next=null;break;}
            const ids=snap.docs.filter(d=>d.data().privateRefund===true&&postIdOk(d.id)).map(d=>refundPosts.doc(d.id));
            const privateDocs=ids.length?await db.getAll(...ids,{fieldMask:['center']}):[];
            const privateMap=new Map(privateDocs.filter(d=>d.exists).map(d=>[d.id,d.data()]));
            for(const d of snap.docs){
                const p=d.data();
                after=dateOnly(p.at)?{id:d.id,dateOnly:p.at}:{id:d.id,seconds:p.at?.seconds,nanoseconds:p.at?.nanoseconds??0};
                if(!validCursor(after))throw new HttpsError('failed-precondition','게시글 날짜를 확인할 수 없어요.');
                if(p.isNotice!==true&&refundPostVenue(p,privateMap.get(d.id))===center)
                    rows.push({id:d.id,at:after.dateOnly||{seconds:after.seconds,nanoseconds:after.nanoseconds},privateRefund:p.privateRefund===true});
                if(rows.length===size)break;
            }
            const complete=after.id===snap.docs.at(-1).id&&snap.size<100;
            next=complete?null:after;
            if(rows.length===size||complete)break;
        }
        return {rows,next};
    }
    case 'saveRefundPost': {
        const {postId}=data, edit=data.edit===true;
        const title=typeof data.title==='string'?data.title.trim():'';
        const content=typeof data.content==='string'?data.content.trim():'';
        if(!postIdOk(postId)||!title||title.length>180||!content||content.length>5000)
            throw new HttpsError('invalid-argument','제목이나 내용이 너무 길거나 올바르지 않습니다.');
        const slots=refundBookingSlots(content);
        const refundAccount=verifiedRefundAccount(content,data.refundAccount);
        const priv=refundPosts.doc(postId), pub=publicPosts.doc(postId);
        return db.runTransaction(async tx=>{
            const existing=(await tx.get(priv)).data();
            if(edit){
                if(existing?.uid!==uid)throw new HttpsError('permission-denied','작성자만 본문과 환불 계좌를 수정할 수 있어요.');
                if(slots.some(slot=>slot.center&&slot.center!==(existing.center||'국제')))
                    throw new HttpsError('invalid-argument','다른 구장에 대한 요청은 새 글로 등록해 주세요.');
                tx.update(priv,{title,content,refundAccount});
                return {saved:true,queued:false,slots};
            }
            if(existing?.uid===uid)return {saved:true,queued:existing.queued===true,slots:refundBookingSlots(existing.content)};
            if(existing||(await tx.get(pub)).exists)throw new HttpsError('already-exists','글쓰기 창을 다시 열어 주세요.');
            const owner=(await tx.get(db.collection('users').doc(uid))).data();
            if(!owner)throw new HttpsError('permission-denied','가입한 계정으로 로그인해 주세요.');
            const slotCenters=[...new Set(slots.map(s=>s.center).filter(Boolean))];
            const center=slotCenters[0]||data.center||'국제';
            if(!knownVenue(center)||slotCenters.length>1||(data.center&&data.center!==center))throw new HttpsError('invalid-argument','구장별로 나누어 환불 요청을 작성해 주세요.');
            const intl=center==='국제';
            const global=(await tx.get(db.collection('settings').doc('global'))).data();
            if(!refundPublicVenue(global,center)&&!managedVenueIds(owner,uid===await developerUid()).includes(center))
                throw new HttpsError('permission-denied','현재 이용할 수 있는 구장을 선택해 주세요.');
            const now=Date.now();
            // New board picker binds the chosen schedule to the authenticated
            // user's actual active reservation snapshot. Legacy manually typed
            // requests remain supported as free-form private correspondence.
            if(data.reservationSelections!==undefined){
                const chosen=data.reservationSelections;
                if(!Array.isArray(chosen)||!chosen.length||chosen.length>30||!chosen.every(s=>validVenueSlotId(s?.id)))
                    throw new HttpsError('invalid-argument','취소할 예약을 다시 선택해 주세요.');
                const docs=await tx.getAll(...chosen.map(s=>db.collection('reservations').doc(s.id)));
                if(!validRefundSelection(chosen,docs.map(d=>({id:d.id,data:d.data()})),slots,uid,owner,center,now))
                    throw new HttpsError('failed-precondition','예약 정보가 바뀌었어요. 내 예약을 다시 불러와 선택해 주세요.');
            }
            const cfg=ready()?normalizeSettings((await tx.get(settingsRef)).data()):null;
            const memberOn=cfg?.member&&cfg.memberSince<=now;
            const adminOn=cfg?.admin&&cfg.adminSince<=now;
            const admins=adminOn?await scopedAdminDocs((await tx.get(db.collection('users').where('isAdmin','==',true))).docs,[center]):[];
            const budget=seen.doc(idHash(uid+':cancel-request-rate:'+Math.floor(now/60000)));
            const count=(await tx.get(budget)).data()?.count??0;
            if(count>=4)throw new HttpsError('resource-exhausted','잠시 뒤 취소 요청을 다시 등록해 주세요.');
            const at=FieldValue.serverTimestamp();
            const author=safeLine(owner.name,40)||'회원';
            tx.set(budget,{bookingAt:now,count:count+1});
            tx.create(pub,{category:'취소/환불',title:'취소/환불 요청',author:'회원',content:'작성자와 관리자만 확인할 수 있는 글입니다.',
                isNotice:false,noticeOrder:999,privateRefund:true,at});
            tx.create(priv,{title,content,author,uid,center,international:intl,at,queued:admins.length>0,...(refundAccount?{refundAccount}:{})});
            // Keep only a pointer. Reading the exact post checks the owner again, so
            // deleting the post removes this shortcut without retaining bank data.
            if(refundAccount||(!data.refundAccount&&readPriorRefundAccount(content)))
                tx.set(refundAccountPointers.doc(uid),{postId});
            const noticeTitle=venueName(center)+' 예약 취소 요청';
            const schedule=refundBookingSummary(slots);
            const locked=refundBookingSummary(slots,3)||'취소/환불 요청이 등록됐어요. 앱에서 확인해 주세요.';
            const noticeName=/^[\p{L}\p{M} .·-]+$/u.test(author)?author:'회원';
            const adminBody=['예약자: '+noticeName,schedule||'예약 내역은 비공개 요청글을 확인해 주세요.'].join('\n');
            for(const admin of admins)stageNotice(tx,{uid:admin.id,id:idHash('private-refund:'+postId+':admin:'+admin.id),
                role:'admin',kind:'refund_requested',center,bookingAt:now,title:noticeTitle,body:adminBody,bank:'',lockedScreenBody:locked,postId});
            if(memberOn){
                const receipt='요청이 접수됐어요. 아직 취소 또는 환불이 완료된 것은 아니에요.';
                const shortSchedule=refundBookingSummary(slots,3);
                stageNotice(tx,{uid,id:idHash('private-refund:'+postId+':member:'+uid),
                    role:'member',kind:'cancel_requested',center,bookingAt:now,title:noticeTitle+' 접수',bank:'',
                    body:[schedule,receipt].filter(Boolean).join('\n'),
                    lockedScreenBody:[shortSchedule,receipt].filter(Boolean).join('\n')});
            }
            return {saved:true,queued:admins.length>0,slots};
        });
    }
    case 'adminRefundRows': {
        if(!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 이용할 수 있어요.');
        const ids=data.postIds;
        if(!Array.isArray(ids)||!ids.length||ids.length>100||!ids.every(postIdOk))
            throw new HttpsError('invalid-argument','게시판을 새로고침해 주세요.');
        const docs=await db.getAll(...[...new Set(ids)].map(id=>refundPosts.doc(id)),{fieldMask:['author','refundCompleted','center']});
        if(!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 이용할 수 있어요.');
        const scope=await adminScope(uid);
        return {rows:docs.filter(doc=>doc.exists&&scope.includes(doc.data().center||'국제')).map(doc=>{
            const post=doc.data();
            return {id:doc.id,author:safeLine(post.author,40)||'회원',completed:post.refundCompleted===true};
        })};
    }
    case 'setRefundCompleted': {
        if(!postIdOk(data.postId)||typeof data.completed!=='boolean')
            throw new HttpsError('invalid-argument','요청 글과 처리 상태를 확인해 주세요.');
        const ref=refundPosts.doc(data.postId);
        return db.runTransaction(async tx=>{
            const profile=(await tx.get(db.collection('users').doc(uid))).data();
            if(profile?.isAdmin!==true)throw new HttpsError('permission-denied','관리자만 이용할 수 있어요.');
            const post=(await tx.get(ref)).data();
            if(!post||!managedVenueIds(profile,uid===await developerUid()).includes(post.center||'국제'))throw new HttpsError('not-found','담당 구장의 요청 글을 확인할 수 없습니다.');
            const completed=data.completed;
            if((post.refundCompleted===true)!==completed){
                const at=FieldValue.serverTimestamp();
                tx.update(ref,completed?{refundCompleted:true,refundCompletedAt:at,refundCompletedBy:uid}:
                    {refundCompleted:false,refundReopenedAt:at,refundReopenedBy:uid});
            }
            return {completed};
        });
    }
    case 'refundPost': {
        if(!postIdOk(data.postId))throw new HttpsError('invalid-argument','유효하지 않은 게시글입니다.');
        const post=(await refundPosts.doc(data.postId).get()).data();
        const admin=post&&withinScope(await adminScope(uid),[post.center||'국제']);
        if(!post||(post.uid!==uid&&!admin))throw new HttpsError('not-found','이 계정에서 열 수 있는 게시글이 아닙니다.');
        return {title:post.title,content:post.content,author:post.author,category:'취소/환불',privateRefund:true,
            center:post.center||'국제',at:Number.isFinite(post.at?.seconds)?{seconds:post.at.seconds,nanoseconds:post.at.nanoseconds??0}:typeof post.at==='string'?post.at:null,own:post.uid===uid,canCopyRefund:admin===true,...(admin?{refundCompleted:post.refundCompleted===true}:{})};
    }
    case 'deleteRefundPost': {
        if(!postIdOk(data.postId))throw new HttpsError('invalid-argument','유효하지 않은 게시글입니다.');
        const scope=await adminScope(uid);
        const priv=refundPosts.doc(data.postId);
        return db.runTransaction(async tx=>{
            const post=(await tx.get(priv)).data();
            if(!post||(post.uid!==uid&&!scope.includes(post.center||'국제')))throw new HttpsError('not-found','이 계정에서 삭제할 수 있는 게시글이 아닙니다.');
            tx.delete(priv);
            tx.delete(publicPosts.doc(data.postId));
            return {deleted:true};
        });
    }
    case 'cancelRequest': {
        if(!ready())return {queued:false};
        const now=Date.now();
        const postId=typeof data.postId==='string'&&/^[A-Za-z0-9]{20}$/.test(data.postId)?data.postId:null;
        const ids=Array.isArray(data.ids)?[...new Set(data.ids)]:[];
        if(!postId&&(!ids.length||ids.length>60||!ids.every(id=>validVenueSlotId(id))))throw new HttpsError('invalid-argument','알림을 보낼 예약을 확인해 주세요.');
        return db.runTransaction(async tx=>{
            const cfg=normalizeSettings((await tx.get(settingsRef)).data());
            const memberOn=cfg.member&&cfg.memberSince<=now;
            const adminOn=cfg.admin&&cfg.adminSince<=now;
            if(!memberOn&&!adminOn)return {queued:false};
            const owner=(await tx.get(db.collection('users').doc(uid))).data();
            if(!owner)return {queued:false};
            let key,details,title,pendingSlots,center='국제';
            if(postId){
                const post=(await tx.get(db.collection('posts').doc(postId))).data();
                const at=post?.at?.toMillis?.()??0;
                if(post?.uid!==uid||post.category!=='취소/환불'||!knownVenue(post.cancelCenter||'국제')||post.isNotice===true||
                   !at||at>now+60000||now-at>900000)return {queued:false};
                center=post.cancelCenter||'국제';
                key='post:'+postId;
                details='게시판의 취소/환불 요청을 확인해 주세요.';
                title=venueName(center)+' 예약 취소 요청';
            }else{
                const docs=await tx.getAll(...ids.map(id=>db.collection('reservations').doc(id)));
                const active=docs.map(doc=>({id:doc.id,d:doc.data()})).filter(({id,d})=>d?.uid===uid&&d.status==='PENDING'&&cancellationSlot(d,id,now));
                if(active.length!==ids.length)throw new HttpsError('failed-precondition','가예약의 상태가 바뀌었어요. 예약 내역을 다시 확인해 주세요.');
                center=active[0]?.d?.center;
                if(!knownVenue(center)||active.some(({d})=>d.center!==center))throw new HttpsError('invalid-argument','구장별로 나누어 취소를 요청해 주세요.');
                pendingSlots=active.map(({id,d})=>({id,key:removalKey(id,d)}));
                const slots=active.map(({d})=>d.date+' '+d.court+'코트 '+d.time+'시').sort();
                key='pending:'+idHash(active.map(({id,d})=>id+':'+(d.requestId||d.at?.toMillis?.()||'')).sort().join('|'));
                details=slots.length>3?slots.slice(0,3).join(' · ')+' 외 '+(slots.length-3)+'칸':slots.join(' · ');
                title=venueName(center)+' 가예약 취소 요청';
            }
            const event=seen.doc(idHash(uid+':cancel-request:'+key));
            const previous=(await tx.get(event)).data();
            if(previous)return {queued:previous.adminQueued!==false};
            const budget=seen.doc(idHash(uid+':cancel-request-rate:'+Math.floor(now/60000)));
            const count=(await tx.get(budget)).data()?.count??0;
            if(count>=4)return {queued:false};
            const admins=adminOn?(await scopedAdminDocs((await tx.get(db.collection('users').where('isAdmin','==',true))).docs,[center])).filter(d=>d.id!==uid):[];
            if(!admins.length&&!memberOn)return {queued:false};
            const name=safeLine(owner.name,40);
            const body=[name?'예약자: '+name:'',details,'요청 접수 상태이며 아직 취소 또는 환불이 완료되지 않았습니다.'].filter(Boolean).join('\n');
            tx.create(event,{bookingAt:now,total:admins.length+Number(memberOn),adminQueued:admins.length>0});
            tx.set(budget,{bookingAt:now,count:count+1});
            for(const admin of admins)stageNotice(tx,{uid:admin.id,id:idHash(event.id+':'+admin.id),role:'admin',
                kind:'cancel_requested',center,bookingAt:now,title,body,bank:'',
                ...(pendingSlots?{pendingOwner:uid,pendingSlots}:{}),
                lockedScreenBody:[name?'예약자: '+name:'',details].filter(Boolean).join(' · ').slice(0,160)});
            if(memberOn){
                const memberDetails=postId?'취소/환불 게시판에 요청이 등록되었습니다.':details;
                stageNotice(tx,{uid,id:idHash(event.id+':'+uid),role:'member',kind:'cancel_requested',center,bookingAt:now,title:title+' 접수',
                    bank:'',body:[memberDetails,'아직 취소 또는 환불이 완료된 것은 아닙니다.'].join('\n'),
                    lockedScreenBody:'요청이 접수됐어요. 아직 취소 또는 환불이 완료된 것은 아니에요.'});
            }
            return {queued:admins.length>0};
        });
    }
    case 'depositReportStatus': {
        const reports=activeDepositReports((await depositReports.doc(idHash(uid)).get()).data(),Date.now());
        return {keys:reports.map(r=>r.key)};
    }
    case 'reportDeposit': {
        const key=depositReportKey(data.requestId,data.seconds,data.nanos);
        if(!key||!validVenueSlotId(data.anchor)||
           !Number.isSafeInteger(data.amount)||data.amount<1||data.amount>100000000)
            throw new HttpsError('invalid-argument','가예약과 실제 이체한 금액을 다시 확인해 주세요.');
        const now=Date.now(), receipt=depositReports.doc(idHash(uid));
        return db.runTransaction(async tx=>{
            const actor=(await tx.get(db.collection('users').doc(uid))).data();
            if(!actor||actor.isAdmin===true)throw new HttpsError('permission-denied','예약자 본인만 입금 완료를 알릴 수 있어요.');
            const query=await tx.get(db.collection('reservations').where('requestId','==',data.requestId).limit(25));
            const group=depositReportGroup(query.docs.map(x=>({id:x.id,d:x.data()})),uid,data.anchor,key,now);
            if(!group)throw new HttpsError('failed-precondition','승인 대기 중인 본인 가예약을 찾지 못했어요.');
            const recent=activeDepositReports((await tx.get(receipt)).data(),now);
            if(recent.some(r=>r.key===key))return {received:true,duplicate:true,key};
            if(recent.length>=150||recent.filter(r=>r.at>=now-60000).length>=8)
                throw new HttpsError('resource-exhausted','요청이 많아요. 잠시 뒤 다시 시도해 주세요.');
            const cfg=normalizeSettings((await tx.get(settingsRef)).data());
            const admins=(await scopedAdminDocs((await tx.get(db.collection('users').where('isAdmin','==',true))).docs,[group.center])).map(d=>d.id);
            const plan=planDepositNotices(group,data.amount,now,admins);
            if(!plan.length)throw new HttpsError('failed-precondition','관리자에게 앱으로 전달할 수 없어요. 문자로 알려 주세요.');
            const push=ready()&&cfg.admin&&cfg.adminSince<=now;
            for(const entry of plan)stageNotice(tx,entry,push);
            tx.set(receipt,{recent:[...recent,{key,at:now,until:group.until}]});
            return {received:true,duplicate:false,key,push};
        });
    }
    case 'depositReviewQueue': {
        if(!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 이용할 수 있어요.');
        const scope=await adminScope(uid);
        if(!scope.length)return {entries:[],truncated:false};
        const now=Date.now(), limit=400;
        const today=new Date(now+9*3600000).toISOString().slice(0,10);
        // Reuse the deployed admin pending reservations index. Do not scan member receipts.
        const [snap,policy]=await Promise.all([
            db.collection('reservations').where('center','in',scope).where('status','==','PENDING')
                .where('date','>=',today).orderBy('date','asc').limit(limit+1).get(),
            db.doc('_reservationExpiryControl/policy').get(),
        ]);
        const groups=depositReviewCandidates(snap.docs.slice(0,limit).map(d=>({id:d.id,d:d.data()})),now);
        const owners=[...new Set(groups.map(g=>g.first.d.uid))];
        const receipts=new Map();
        for(let i=0;i<owners.length;i+=80){
            const ids=owners.slice(i,i+80);
            const docs=await db.getAll(...ids.map(owner=>depositReports.doc(idHash(owner))));
            docs.forEach((doc,j)=>receipts.set(ids[j],doc.data()));
        }
        const reportedGroups=groups.filter(g=>activeDepositReports(receipts.get(g.first.d.uid),now).some(r=>r.key===g.key));
        const shared=policy.data();
        const locals=scope.filter(c=>c!=='국제');
        const localDocs=locals.length?await db.getAll(...locals.map(c=>db.doc('_reservationExpiryControl/venue_'+c))):[];
        const policyFor=center=>effectiveExpiryPolicy(shared,localDocs.find(d=>d.id==='venue_'+center)?.data());
        const dueSlots=reportedGroups.filter(g=>depositReviewDeadline(g,policyFor(g.first.d.center))!==null)
            .flatMap(g=>g.rows.map(r=>r.id));
        const locked=new Set();
        for(let i=0;i<dueSlots.length;i+=80){
            const docs=await db.getAll(...dueSlots.slice(i,i+80).map(id=>db.collection('slot_locks').doc(id)));
            for(const doc of docs)if(doc.exists)locked.add(doc.id);
        }
        if(!withinScope(await adminScope(uid),scope))throw new HttpsError('permission-denied','관리 권한이 변경되었습니다.');
        const sorted=depositReviewRows(reportedGroups,receipts,policyFor,locked,now);
        return {entries:sorted.slice(0,80),truncated:snap.size>limit||sorted.length>80};
    }
    case 'depositReviewApproval': {
        if(!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 이용할 수 있어요.');
        const key=depositReportKey(data.requestId,data.seconds,data.nanos);
        if(!key||!validVenueSlotId(data.anchor))
            throw new HttpsError('invalid-argument','가예약을 다시 선택해 주세요.');
        const scope=await adminScope(uid);
        if(!scope.includes(venueForSlotId(data.anchor)))throw new HttpsError('permission-denied','담당 구장만 승인할 수 있어요.');
        const now=Date.now();
        const snap=await db.collection('reservations').where('requestId','==',data.requestId).limit(25).get();
        const rows=snap.docs.map(doc=>({id:doc.id,d:doc.data()}));
        const hit=depositReviewCandidates(rows,now).find(g=>g.key===key&&g.rows.some(r=>r.id===data.anchor));
        if(!hit||snap.size>24)return {approval:null};
        const receipt=(await depositReports.doc(idHash(hit.first.d.uid)).get()).data();
        if(!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 이용할 수 있어요.');
        return {approval:depositReviewApproval(rows,data.anchor,key,receipt,Date.now())};
    }
    case 'confirmCancellation': {
        if(!ready()||!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 처리할 수 있습니다.');
        const scope=await adminScope(uid);
        const id=data.recoveryId;
        if(typeof id!=='string'||!/^\d{8}_\d{6}_[a-z0-9]{1,5}$/.test(id))throw new HttpsError('invalid-argument','취소 기록이 올바르지 않습니다.');
        const meta=(await db.collection('recovery_points').doc('recovery_meta_'+id).get()).data();
        const at=Date.now();
        if(meta?.operation!=='RESERVATION_DELETE'||meta.actorUid!==uid||
           !Number.isSafeInteger(meta.createdAtMs)||meta.createdAtMs>at+60000||at-meta.createdAtMs>300000||
           !Number.isInteger(meta.chunkCount)||meta.chunkCount<1||meta.chunkCount>4)return {queued:false};
        let count=0;
        for(let i=0;i<meta.chunkCount;i++){
            const chunk=(await db.collection('recovery_chunks').doc('recovery_chunk_'+id+'_'+String(i).padStart(3,'0')).get()).data();
            if(chunk?.recoveryId!==id||!Array.isArray(chunk.items)||chunk.items.length>20)continue;
            for(const item of chunk.items){
                if(item.collection!=='reservations'||item.exists!==true)continue;
                const previous=item.data, slotId=item.docId;
                const record=cancellationSlot(previous,slotId,at);
                if(!record||!scope.includes(record.center))continue;
                const current=(await db.collection('reservations').doc(slotId).get()).data();
                if(current&&current.status!=='CANCELED'&&removalKey(slotId,current)===removalKey(slotId,previous))continue;
                if(previous.status==='PENDING'&&typeof previous.requestId==='string'){
                    const audit=(await db.collection('_reservationExpiryAudit').doc(idHash(previous.requestId)).get()).data();
                    const expired=expiryCancellation(audit);
                    if(expired&&expired.uid===record.uid&&expired.center===record.center&&Math.abs(expired.at-at)<300000&&
                       expired.slots.some(slot=>slot.court===previous.court&&slot.time===previous.time))continue;
                }
                await enqueueRemoval(record,removalKey(slotId,previous));
                count++;
            }
        }
        return {queued:count>0};
    }
    case 'detail': {
        if(!noticeIdOk(data.id))throw new HttpsError('invalid-argument','유효하지 않은 알림입니다.');
        const ref=inboxFor(uid).doc(data.id);
        const item=(await ref.get()).data();
        const policy=inboxPolicy((await noticeUsers.doc(uid).get()).data());
        if(!item||(item.role==='admin'&&!await adminRole(uid))||
           (policy.days&&item.bookingAt<Date.now()-policy.days*dayMs))
            throw new HttpsError('not-found','삭제되었거나 이 계정에서 열 수 없는 알림이에요.');
        const finish=async detail=>{
            if(data.markRead===true&&unreadNotice(item)){
                // Update (not merge-set): concurrent retention/deletion cannot recreate an item.
                try{await ref.update({readAt:FieldValue.serverTimestamp()});}
                catch(e){if(e.code!==5)throw e;}
            }
            return detail;
        };
        if(item.role==='admin'&&!withinScope(await adminScope(uid),noticeCenters(item)))throw new HttpsError('permission-denied','담당 구장 알림만 확인할 수 있어요.');
        const safeBank=item.role==='member'&&item.kind==='received'?bankForReceivedNotice(item,(await db.doc('settings/global').get()).data()):'';
        const detail={id:data.id,title:item.title,body:item.body,bank:safeBank,kind:item.kind||null,role:item.role,center:item.center||'국제'};
        if(item.role==='admin'&&item.kind==='canceled')return finish({...detail,expiry:item.expiry===true||item.title==='국제테니스장 가예약 자동취소'});
        if(item.role==='admin'&&item.kind==='refund_requested'&&postIdOk(item.postId))return finish({...detail,postId:item.postId});
        if(item.role==='admin'&&item.kind==='cancel_requested'&&Array.isArray(item.pendingSlots))
            return finish({...detail,pendingCancel:await resolvePendingCancellation(item,Date.now())});
        if(item.role!=='admin'||!['received','deposit_reported'].includes(item.kind))return finish(detail);
        // A link grants no privileges and performs no booking write.
        if(typeof item.requestId!=='string'||item.requestId.length>200)return finish({...detail,approval:null});
        const docs=await db.collection('reservations').where('requestId','==',item.requestId).limit(25).get();
        const rows=docs.docs.map(doc=>({id:doc.id,d:doc.data()}));
        if(item.kind==='deposit_reported'){
            return finish({...detail,approval:depositReportApproval(rows,item,Date.now())});
        }
        return finish({...detail,approval:approvalTarget(rows,item,Date.now())});
    }
    case 'inboxUnread': {
        const [admin,profile]=await Promise.all([adminRole(uid),noticeUsers.doc(uid).get()]);
        const policy=inboxPolicy(profile.data());
        const cutoff=Math.max(inboxUnreadSince,policy.days?Date.now()-policy.days*dayMs:0);
        const scope=admin?await adminScope(uid):[];
        // Use only the existing bookingAt index. Return no details and never mutate the inbox.
        const {docs}=await inboxOrder(uid).where('bookingAt','>=',cutoff).limit(policy.count)
            .select('role','center','centers','bookingAt','readAt').get();
        return {unread:docs.reduce((count,snapshot)=>{
            const item=snapshot.data();
            return count+Number(canShowNotice(item,admin,cutoff,scope)&&unreadNotice(item));
        },0)};
    }
    case 'inbox': {
        const pageSize=data.pageSize===20?20:10;
        const user=noticeUsers.doc(uid);
        const [admin,profile]=await Promise.all([adminRole(uid),user.get()]);
        const policy=inboxPolicy(profile.data());
        const cutoff=policy.days?Date.now()-policy.days*dayMs:0;
        const docs=await inboxOrder(uid).limit(policy.count+1).get();
        if(docs.size>policy.count||docs.docs.some(d=>cutoff&&(d.data().bookingAt||0)<cutoff)){
            if(!profile.data()?.cleanupAt)await user.set({cleanupAt:Date.now()},{merge:true});
        }
        const scope=admin?await adminScope(uid):[];
        const allowed=docs.docs.slice(0,policy.count).filter(d=>canShowNotice(d.data(),admin,cutoff,scope));
        const pageCount=Math.max(1,Math.ceil(allowed.length/pageSize));
        const page=Number.isInteger(data.page)?Math.min(pageCount,Math.max(1,data.page)):1;
        // Clients from before paging still receive the entries array.
        const visible=allowed.slice((page-1)*pageSize,page*pageSize);
        const config=visible.some(x=>x.data().role==='member'&&x.data().kind==='received')?(await db.doc('settings/global').get()).data():null;
        return {page,pageCount,total:allowed.length,unread:allowed.filter(x=>unreadNotice(x.data())).length,policy,entries:visible.map(x=>{
            const item=x.data();const {title,body,bookingAt,role,delivery,kind,pendingSlots}=item;
            return {id:x.id,title,body,bank:bankForReceivedNotice(item,config),center:item.center||'국제',bookingAt,role,delivery,kind:kind||null,unread:unreadNotice(item),
                pendingCancel:role==='admin'&&kind==='cancel_requested'&&Array.isArray(pendingSlots)};
        })};
    }
    case 'saveInboxPolicy': {
        const policy=inboxPolicy(data);
        if(data.count!==policy.count||data.days!==policy.days)
            throw new HttpsError('invalid-argument','보관 개수와 기간을 다시 선택해 주세요.');
        const ref=noticeUsers.doc(uid);
        await ref.set({...policy,cleanupAt:Date.now()},{merge:true});
        return {policy};
    }
    case 'deleteInbox': {
        const ids=Array.isArray(data.ids)?[...new Set(data.ids)]:[];
        if(!ids.length||ids.length>20||!ids.every(noticeIdOk))
            throw new HttpsError('invalid-argument','지울 알림을 선택해 주세요.');
        const batch=db.batch();
        for(const id of ids)batch.delete(inboxFor(uid).doc(id));
        await batch.commit();
        return {removed:ids.length};
    }
    default: throw new HttpsError('invalid-argument','지원하지 않는 요청입니다.');
    }
});

async function resolvePendingCancellation(item,now){
    if(!item.pendingSlots.length||item.pendingSlots.length>60||typeof item.pendingOwner!=='string')return null;
    const refs=item.pendingSlots.filter(e=>validVenueSlotId(e?.id));
    if(refs.length!==item.pendingSlots.length)return null;
    const docs=await db.getAll(...refs.map(e=>db.collection('reservations').doc(e.id)));
    const details=[];
    let name='';
    docs.forEach((doc,i)=>{
        const d=doc.data();
        if(d?.uid!==item.pendingOwner||d?.status!=='PENDING'||!cancellationSlot(d,doc.id,now)||removalKey(doc.id,d)!==refs[i].key||
            Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00')<=now)return;
        const at=d.at||d.createdAt||d.pendingAt;
        const stamp=Number.isInteger(at?.seconds)?at.seconds*1000+(at.nanoseconds||0)/1000000:(at?.toMillis?.()||null);
        const identity=JSON.stringify([d.requestId||null,d.uid||null,stamp,d.name||'',d.phone||'',d.center||'',d.date||'',d.court,d.time]);
        name||=safeLine(d.name,40);
        if(d.center!==(item.center||'국제'))return;
        details.push({id:doc.id,date:d.date,center:d.center,court:d.court,time:d.time,identity});
    });
    return details.length?{name,center:item.center||'국제',details}:null;
}
async function enqueue(base) {
    if(!ready()||!knownVenue(base?.center)||base?.status!=='PENDING'||base?.paymentUid!=='TRANSFER'||
        typeof base?.requestId!=='string'||base.requestId.length>200)return;
    const event=seen.doc(idHash(base.requestId));
    await db.runTransaction(async tx=>{
        if((await tx.get(event)).exists)return;
        const prefs=(await tx.get(settingsRef)).data();
        if(!prefs?.member&&!prefs?.admin)return;
        const pending=await tx.get(db.collection('reservations').where('requestId','==',base.requestId).limit(25));
        const group=pendingGroup(pending.docs.map(doc=>({id:doc.id,d:doc.data()})),base,Date.now());
        if(!group)return;
        const member=await tx.get(db.collection('users').doc(group.uid));
        if(!member.exists)return;
        const admins=prefs.admin ? (await scopedAdminDocs((await tx.get(db.collection('users').where('isAdmin','==',true))).docs,[group.center])).map(d=>d.id):[];
        const bank=(await tx.get(db.doc('settings/global'))).data();
        const shared=(await tx.get(db.doc('_reservationExpiryControl/policy'))).data();
        const local=group.center==='국제'?null:(await tx.get(db.doc('_reservationExpiryControl/venue_'+group.center))).data();
        const expiry=effectiveExpiryPolicy(shared,local);
        const plan=planNotices(group,prefs,admins,bankForVenue(bank,group.center),expiry);
        if(!plan.length)return;
        tx.create(event,{bookingAt:group.at,total:plan.length});
        for(const entry of plan)stageNotice(tx,entry);
    });
}
function removalKey(id,data){
    const at=data?.at;
    const stamp=Number.isInteger(at?.seconds)?at.seconds+':'+at.nanoseconds:(at?.toMillis?.()||'');
    return 'removed:'+idHash(JSON.stringify([id,data?.uid,data?.requestId||'',stamp]));
}
function stageNotice(tx,entry,push=true){
    const {uid,id,role,kind,bookingAt,body,lockedScreenBody,bank,title,...target}=entry;
    tx.create(inboxFor(uid).doc(id),{title,body,bank,bookingAt,role,kind,delivery:push?'queued':'inbox_only',...target});
    if(push)tx.create(jobs.doc(id),{uid,role,kind,bookingAt,state:'queued',title,lockedScreenBody,center:target.center||'국제',...(target.centers?{centers:target.centers}:{})});
}
async function enqueueCancellation(record,key){
    if(!ready()||!record||record.at>Date.now()+15000||Date.now()-record.at>DEFAULT_TTL)return;
    const ref=seen.doc(idHash('cancellation:'+key));
    await db.runTransaction(async tx=>{
        if((await tx.get(ref)).exists)return;
        const prefs=(await tx.get(settingsRef)).data();
        if(!prefs?.member&&!prefs?.admin)return;
        const owner=await tx.get(db.collection('users').doc(record.uid));
        if(!owner.exists)return;
        // Booking/withdrawal *requests* have their own queue and are not filtered here.
        const admins=prefs.admin?(await tx.get(db.collection('users').where('isAdmin','==',true))).docs
            .filter(d=>d.id!==record.uid):[];
        const scoped=await scopedAdminDocs(admins,[record.center||'국제']);
        const profiles=scoped.length?await tx.getAll(...scoped.map(doc=>noticeUsers.doc(doc.id))):[];
        const plan=planCancellation(record,key,prefs,profiles.filter(d=>adminProcessingEnabled(d.data())).map(d=>d.id));
        if(!plan.length)return;
        tx.create(ref,{bookingAt:record.at,total:plan.length});
        for(const entry of plan)stageNotice(tx,entry);
    });
}
const cancelMarkers=db.collection('recovery_points');
async function enqueueRemoval(record,key){
    const marker=(await cancelMarkers.doc('notice_cancel_'+key.slice('removed:'.length)).get()).data();
    const markerAt=marker?.noticeMarkerAt?.toMillis?.();
    if(!markerAt||Math.abs(record.at-markerAt)>300000||!/^[A-Za-z0-9]{20}$/.test(marker.group??'')){
        await enqueueCancellation(record,key);
        return;
    }
    const group=(await cancelMarkers.doc(marker.group).get()).data();
    const at=group?.noticeMarkerAt?.toMillis?.();
    if(at!==markerAt||Date.now()-at>DEFAULT_TTL||!Array.isArray(group.slots)||group.slots.length>150||
       !group.slots.some(s=>s.key===key.slice('removed:'.length)&&s.uid===record.uid))return;
    const distinct=new Set();
    const events=group.slots.flatMap(slot=>{
        const e=typeof slot?.key==='string'&&/^[0-9a-f]{64}$/.test(slot.key)?cancellationSlot(slot,slot.id,at):null;
        if(!e||distinct.has(slot.id))return [];
        distinct.add(slot.id);
        return [{record:e,id:slot.id,key:slot.key}];
    });
    if(!events.length)return;
    const ref=seen.doc(idHash('batch-cancellation:'+marker.group));
    if((await ref.get()).exists)return;
    await db.runTransaction(async tx=>{
        if((await tx.get(ref)).exists)return;
        const prefs=normalizeSettings((await tx.get(settingsRef)).data());
        if(!prefs.member&&!prefs.admin)return;
        const current=await tx.getAll(...events.map(e=>db.collection('reservations').doc(e.id)));
        // Rebooked hours can exist again. Never announce a cancellation for
        // a grouped slot whose original reservation is still active.
        const removed=events.filter((e,i)=>{
            const d=current[i].data();
            return !d||d.status==='CANCELED'||removalKey(e.id,d)!=='removed:'+e.key;
        }).map(e=>e.record);
        if(!removed.length)return;
        const owners=await tx.getAll(...[...new Set(removed.map(e=>e.uid))].map(uid=>db.collection('users').doc(uid)));
        const allowed=new Set(owners.filter(d=>d.exists).map(d=>d.id));
        const admins=prefs.admin?(await tx.get(db.collection('users').where('isAdmin','==',true))).docs:[];
        const profiles=admins.length?await tx.getAll(...admins.map(d=>noticeUsers.doc(d.id))):[];
        const owner=await developerUid();
        const scopes=new Map(admins.map(d=>[d.id,managedVenueIds(d.data(),d.id===owner)]));
        const plan=planGroupedCancellation(removed.filter(e=>allowed.has(e.uid)),marker.group,at,prefs,
            profiles.filter(d=>adminProcessingEnabled(d.data())).map(d=>d.id),(id,center)=>scopes.get(id)?.includes(center));
        if(!plan.length)return;
        tx.create(ref,{bookingAt:at,total:plan.length});
        for(const entry of plan)stageNotice(tx,entry);
    });
}
async function trimCancellationMarkers(){
    // The notices expire after 30 minutes. Keep the atomic marker and group
    // longer than Firestore's retry window so redeliveries cannot split a group.
    const expired=await cancelMarkers.where('noticeMarkerAt','<',Timestamp.fromMillis(Date.now()-3*86400000)).limit(160).get();
    if(expired.empty)return;
    const batch=db.batch();
    for(const item of expired.docs)batch.delete(item.ref);
    await batch.commit();
}
async function enqueueApproval(oldRecord,after,id){
    if(!ready())return;
    const sample=approvedSlot(oldRecord,after,id,Date.now());
    if(!sample)return;
    const key=[sample.uid,sample.requestId||sample.id,sample.stamp].join('|');
    const ref=seen.doc(idHash('approval:'+key));
    await db.runTransaction(async tx=>{
        if((await tx.get(ref)).exists)return;
        const cfg=normalizeSettings((await tx.get(settingsRef)).data());
        if(!cfg.member||cfg.memberSince>sample.at)return;
        const owner=await tx.get(db.collection('users').doc(sample.uid));
        if(!owner.exists)return;
        const results=sample.requestId
            ? (await tx.get(db.collection('reservations').where('requestId','==',sample.requestId).limit(25))).docs
            : [await tx.get(db.collection('reservations').doc(sample.id))];
        const slots=[];
        for(const doc of results){
            const data=doc.data();
            if(data?.status!=='BOOKED'||data.uid!==sample.uid||data.date!==sample.date||data.center!==sample.center||
               data.requestId!==after.requestId||approvalStamp(data)!==sample.stamp||
               (data.at?.toMillis?.()||0)!==sample.sourceAt)continue;
            const current=cancellationSlot(data,doc.id,sample.at);
            if(current)slots.push(...current.slots);
        }
        if(!slots.length)return;
        const entry=planApproval({...sample,slots},key,cfg);
        if(!entry)return;
        tx.create(ref,{bookingAt:sample.at,total:1});
        stageNotice(tx,entry);
    });
}
export const enqueueBookingPush=onDocumentWritten({...opt,retry:true,document:'reservations/{id}'},async event=>{
    const eventAt=Date.parse(event.time);
    if(!Number.isFinite(eventAt)||eventAt>Date.now()+15000||Date.now()-eventAt>DEFAULT_TTL)return;
    const previous=event.data?.before;
    const before=previous?.data(), after=event.data?.after?.data();
    const slotId=previous?.id||event.data?.after?.id||event.params.id;
    if(before&&(!after||after.status==='CANCELED')){
        if(!ready())return;
        const eventTime=Date.parse(event.time);
        const at=Number.isFinite(eventTime)?eventTime:Date.now();
        const record=cancellationSlot(before,slotId,at);
        if(!record)return;
        if(!after&&before.status==='PENDING'&&typeof before.requestId==='string'){
            const audit=(await db.collection('_reservationExpiryAudit').doc(idHash(before.requestId)).get()).data();
            const expired=expiryCancellation(audit);
            // Expiry emits one grouped notice from its atomic audit instead.
            if(expired&&expired.uid===record.uid&&expired.center===record.center&&Math.abs(expired.at-at)<60000&&
               expired.slots.some(slot=>slot.court===before.court&&slot.time===before.time))return;
        }
        if(Date.now()-record.at<=DEFAULT_TTL)await enqueueRemoval(record,removalKey(slotId,before));
        return;
    }
    if(before?.status==='PENDING'&&after?.status==='BOOKED'){
        await enqueueApproval(before,after,slotId);
        return;
    }
    if(!after||before?.requestId===after.requestId)return;
    await enqueue(after);
});
export const enqueueBookingExpiryPush=onDocumentCreated({...opt,retry:true,document:'_reservationExpiryAudit/{id}'},async event=>{
    const record=expiryCancellation(event.data?.data());
    if(record)await enqueueCancellation(record,'expiry:'+event.params.id);
});

async function deliver(jobRef) {
    if(!ready())return;
    const claim=await db.runTransaction(async tx=>{
        const j=(await tx.get(jobRef)).data();
        if(!j||j.state!=='queued')return null;
        const inbox=inboxFor(j.uid).doc(jobRef.id);
        if(!(await tx.get(inbox)).exists){
            tx.update(jobRef,{state:'stopped',finishedAt:FieldValue.serverTimestamp()});
            return null;
        }
        const cfg=normalizeSettings((await tx.get(settingsRef)).data());
        const selected=cfg[j.role] && j.bookingAt>=cfg[j.role+'Since'];
        const fresh=Date.now()-j.bookingAt<=DEFAULT_TTL;
        if(!selected||!fresh){
            tx.update(jobRef,{state:'stopped',finishedAt:FieldValue.serverTimestamp()});
            tx.update(inboxFor(j.uid).doc(jobRef.id),{delivery:'inbox_only'});
            return null;
        }
        tx.update(jobRef,{state:'sending',attemptAt:Date.now()});
        return j;
    });
    if(!claim)return;
    let accepted=0, failed=0, delivery='inbox_only';
    try {
        const allowed=claim.role!=='admin'||withinScope(await adminScope(claim.uid),noticeCenters(claim));
        if(allowed&&claim.role==='admin'&&isQuietAt((await noticeUsers.doc(claim.uid).get()).data(),Date.now())){
            delivery='quiet_hours';
        }else if(allowed){
            const devices=await phones.where('uid','==',claim.uid).limit(8).get();
            for(const snapshot of devices.docs){
                const d=(await snapshot.ref.get()).data();
                if(d?.uid!==claim.uid||Date.now()-d.lastSeenMs>7_776_000_000)continue;
                try{
                    await getMessaging().send(sendOptions(d.token,claim.lockedScreenBody,'booking-'+jobRef.id,claim.title,claim.kind?jobRef.id:undefined));
                    accepted++;
                }catch(e){
                    failed++;
                    if(invalidToken(e)) await db.runTransaction(async tx=>{
                        if((await tx.get(snapshot.ref)).data()?.uid===claim.uid)tx.delete(snapshot.ref);
                    });
                }
            }
            delivery=accepted&&failed?'partial':accepted?'accepted':failed?'failed':'inbox_only';
        }
    }catch(_){delivery='unknown';}
    // Do not blindly retry after a lost provider response; the inbox remains the source of truth.
    const inbox=inboxFor(claim.uid).doc(jobRef.id);
    await db.runTransaction(async tx=>{
        const exists=(await tx.get(inbox)).exists;
        tx.update(jobRef,{state:'finished',delivery,accepted,failed,finishedAt:FieldValue.serverTimestamp()});
        if(exists)tx.update(inbox,{delivery});
    });
    // Schedule retention independent of FCM success or device registration.
    const owner=noticeUsers.doc(claim.uid);
    await db.runTransaction(async tx=>{
        const profile=(await tx.get(owner)).data();
        if(!profile?.cleanupAt)tx.set(owner,{cleanupAt:Date.now()},{merge:true});
    });

}
export const deliverBookingPush=onDocumentCreated({...opt,document:'_bookingNoticeOutbox/{id}'},async event=>{
    if(event.data)await deliver(event.data.ref);
});
export const recoverBookingPush=onSchedule({...opt,schedule:'every 5 minutes',timeZone:'Asia/Seoul',timeoutSeconds:120},async()=>{
    if(!ready())return;
    const stale=await jobs.where('state','==','sending').limit(60).get();
    for(const ref of stale.docs){
        await db.runTransaction(async tx=>{
            const j=(await tx.get(ref.ref)).data();
            if(j?.state==='sending'&&j.attemptAt<Date.now()-180_000){
                const inbox=inboxFor(j.uid).doc(ref.id);
                const exists=(await tx.get(inbox)).exists;
                tx.update(ref.ref,{state:'finished',delivery:'unknown'});
                if(exists)tx.update(inbox,{delivery:'unknown'});
            }
        });
    }
    await trimDueInboxes().catch(()=>{});
    await trimCancellationMarkers().catch(()=>{});
    const queued=await jobs.where('state','==','queued').limit(40).get();
    for(const j of queued.docs)await deliver(j.ref);
    // An overlapping sweep recovers a missed Firestore event without a week of
    // infrastructure retries. Older reservations are never silently replayed.
    const cfg=normalizeSettings((await settingsRef.get()).data());
    if(!cfg.member&&!cfg.admin)return;
    const sweepStart=Date.now();
    const recent=await db.collection('reservations').where('at','>=',Timestamp.fromMillis(sweepStart-900_000))
        .orderBy('at','desc').limit(180).get();
    const checked=new Set();
    for(const doc of recent.docs){
        if(Date.now()-sweepStart>45_000)break;
        const d=doc.data();
        if(!knownVenue(d.center)||d.status!=='PENDING'||d.paymentUid!=='TRANSFER'||!d.requestId||checked.has(d.requestId))continue;
        checked.add(d.requestId);
        await enqueue(d);
    }
});
