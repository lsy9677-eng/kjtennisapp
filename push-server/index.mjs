import {initializeApp} from 'firebase-admin/app';
import {FieldValue,Timestamp,getFirestore} from 'firebase-admin/firestore';
import {getMessaging} from 'firebase-admin/messaging';
import {defineBoolean,defineString} from 'firebase-functions/params';
import {onCall,HttpsError} from 'firebase-functions/v2/https';
import {onDocumentWritten,onDocumentCreated} from 'firebase-functions/v2/firestore';
import {onSchedule} from 'firebase-functions/v2/scheduler';
import {idHash,normalizeSettings,changeSettings,pendingGroup,planNotices,safeLine,cancellationSlot,expiryCancellation,planCancellation,approvalTarget,approvalStamp,approvedSlot,planApproval} from './core.mjs';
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
const inboxFor=uid=>db.collection('_bookingNoticeUsers').doc(uid).collection('inbox');
const ready=()=>readyFlag.value() && /^[A-Za-z0-9_-]{87}$/.test(vapid.value());
const tokenOk=t=>typeof t==='string'&&/^[A-Za-z0-9:_-]{20,512}$/.test(t);
const testDelay=30_000;
const refundPosts=db.collection('_privateRefundPosts');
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

export const bookingPushSettings = onCall({...opt,cors:[APP.slice(0,-1)]},async req=>{
    const uid=req.auth?.uid, data=req.data??{};
    if(!uid)throw new HttpsError('unauthenticated','로그인 후 이용해 주세요.');
    switch(data.action){
    case 'view': {
        const admin=await adminRole(uid);
        return {ready:ready(),publicKey:ready()?vapid.value():'',admin,
          ...(admin?{settings:normalizeSettings((await settingsRef.get()).data())}:{})};
    }
    case 'config': {
        if(!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 저장할 수 있습니다.');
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
    case 'saveRefundPost': {
        const {postId}=data, edit=data.edit===true;
        const title=typeof data.title==='string'?data.title.trim():'';
        const content=typeof data.content==='string'?data.content.trim():'';
        if(!postIdOk(postId)||!title||title.length>180||!content||content.length>5000)
            throw new HttpsError('invalid-argument','제목이나 내용이 너무 길거나 올바르지 않습니다.');
        const priv=refundPosts.doc(postId), pub=publicPosts.doc(postId);
        return db.runTransaction(async tx=>{
            const existing=(await tx.get(priv)).data();
            if(edit){
                if(existing?.uid!==uid)throw new HttpsError('permission-denied','작성자만 본문과 환불 계좌를 수정할 수 있어요.');
                tx.update(priv,{title,content});
                return {saved:true,queued:false};
            }
            if(existing?.uid===uid)return {saved:true,queued:existing.queued===true};
            if(existing||(await tx.get(pub)).exists)throw new HttpsError('already-exists','글쓰기 창을 다시 열어 주세요.');
            const owner=(await tx.get(db.collection('users').doc(uid))).data();
            if(!owner)throw new HttpsError('permission-denied','가입한 계정으로 로그인해 주세요.');
            const intl=data.international===true;
            const now=Date.now();
            const cfg=ready()&&intl?normalizeSettings((await tx.get(settingsRef)).data()):null;
            const memberOn=cfg?.member&&cfg.memberSince<=now;
            const adminOn=cfg?.admin&&cfg.adminSince<=now;
            const admins=adminOn?(await tx.get(db.collection('users').where('isAdmin','==',true).limit(25))).docs:[];
            const budget=seen.doc(idHash(uid+':cancel-request-rate:'+Math.floor(now/60000)));
            const count=(await tx.get(budget)).data()?.count??0;
            if(count>=4)throw new HttpsError('resource-exhausted','잠시 뒤 취소 요청을 다시 등록해 주세요.');
            const at=FieldValue.serverTimestamp();
            const author=safeLine(owner.name,40)||'회원';
            tx.set(budget,{bookingAt:now,count:count+1});
            tx.create(pub,{category:'취소/환불',title:'취소/환불 요청',author:'회원',content:'작성자와 관리자만 확인할 수 있는 글입니다.',
                isNotice:false,noticeOrder:999,privateRefund:true,at});
            tx.create(priv,{title,content,author,uid,international:intl,at,queued:admins.length>0});
            const noticeTitle='국제테니스장 예약 취소 요청';
            const locked='취소/환불 요청이 등록됐어요. 앱에서 확인해 주세요.';
            for(const admin of admins)stageNotice(tx,{uid:admin.id,id:idHash('private-refund:'+postId+':admin:'+admin.id),
                role:'admin',kind:'refund_requested',bookingAt:now,title:noticeTitle,body:locked,bank:'',lockedScreenBody:locked,postId});
            if(memberOn)stageNotice(tx,{uid,id:idHash('private-refund:'+postId+':member:'+uid),
                role:'member',kind:'cancel_requested',bookingAt:now,title:noticeTitle+' 접수',bank:'',
                body:'요청이 접수됐어요. 아직 취소 또는 환불이 완료된 것은 아니에요.',
                lockedScreenBody:'요청이 접수됐어요. 아직 취소 또는 환불이 완료된 것은 아니에요.'});
            return {saved:true,queued:admins.length>0};
        });
    }
    case 'refundPost': {
        if(!postIdOk(data.postId))throw new HttpsError('invalid-argument','유효하지 않은 게시글입니다.');
        const post=(await refundPosts.doc(data.postId).get()).data();
        const admin=post&&await adminRole(uid);
        if(!post||(post.uid!==uid&&!admin))throw new HttpsError('not-found','이 계정에서 열 수 있는 게시글이 아닙니다.');
        return {title:post.title,content:post.content,author:post.author,category:'취소/환불',privateRefund:true,
            own:post.uid===uid,canCopyRefund:admin===true};
    }
    case 'deleteRefundPost': {
        if(!postIdOk(data.postId))throw new HttpsError('invalid-argument','유효하지 않은 게시글입니다.');
        const admin=await adminRole(uid);
        const priv=refundPosts.doc(data.postId);
        return db.runTransaction(async tx=>{
            const post=(await tx.get(priv)).data();
            if(!post||(post.uid!==uid&&!admin))throw new HttpsError('not-found','이 계정에서 삭제할 수 있는 게시글이 아닙니다.');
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
        if(!postId&&(!ids.length||ids.length>60||!ids.every(id=>typeof id==='string'&&/^국제_\d{4}-\d{2}-\d{2}_[1-8]_(?:[0-9]|1[0-9]|2[0-3])$/.test(id))))throw new HttpsError('invalid-argument','알림을 보낼 예약을 확인해 주세요.');
        return db.runTransaction(async tx=>{
            const cfg=normalizeSettings((await tx.get(settingsRef)).data());
            const memberOn=cfg.member&&cfg.memberSince<=now;
            const adminOn=cfg.admin&&cfg.adminSince<=now;
            if(!memberOn&&!adminOn)return {queued:false};
            const owner=(await tx.get(db.collection('users').doc(uid))).data();
            if(!owner)return {queued:false};
            let key,details,title;
            if(postId){
                const post=(await tx.get(db.collection('posts').doc(postId))).data();
                const at=post?.at?.toMillis?.()??0;
                if(post?.uid!==uid||post.category!=='취소/환불'||post.cancelCenter!=='국제'||post.isNotice===true||
                   !at||at>now+60000||now-at>900000)return {queued:false};
                key='post:'+postId;
                details='게시판의 취소/환불 요청을 확인해 주세요.';
                title='국제테니스장 예약 취소 요청';
            }else{
                const docs=await tx.getAll(...ids.map(id=>db.collection('reservations').doc(id)));
                const active=docs.map(doc=>({id:doc.id,d:doc.data()})).filter(({id,d})=>d?.uid===uid&&d.status==='PENDING'&&cancellationSlot(d,id,now));
                if(active.length!==ids.length)throw new HttpsError('failed-precondition','가예약의 상태가 바뀌었어요. 예약 내역을 다시 확인해 주세요.');
                const slots=active.map(({d})=>d.date+' '+d.court+'코트 '+d.time+'시').sort();
                key='pending:'+idHash(active.map(({id,d})=>id+':'+(d.requestId||d.at?.toMillis?.()||'')).sort().join('|'));
                details=slots.length>3?slots.slice(0,3).join(' · ')+' 외 '+(slots.length-3)+'칸':slots.join(' · ');
                title='국제테니스장 가예약 취소 요청';
            }
            const event=seen.doc(idHash(uid+':cancel-request:'+key));
            const previous=(await tx.get(event)).data();
            if(previous)return {queued:previous.adminQueued!==false};
            const budget=seen.doc(idHash(uid+':cancel-request-rate:'+Math.floor(now/60000)));
            const count=(await tx.get(budget)).data()?.count??0;
            if(count>=4)return {queued:false};
            const admins=adminOn?(await tx.get(db.collection('users').where('isAdmin','==',true).limit(25))).docs.filter(d=>d.id!==uid):[];
            if(!admins.length&&!memberOn)return {queued:false};
            const name=safeLine(owner.name,40);
            const body=[name?'예약자: '+name:'',details,'요청 접수 상태이며 아직 취소 또는 환불이 완료되지 않았습니다.'].filter(Boolean).join('\n');
            tx.create(event,{bookingAt:now,total:admins.length+Number(memberOn),adminQueued:admins.length>0});
            tx.set(budget,{bookingAt:now,count:count+1});
            for(const admin of admins)stageNotice(tx,{uid:admin.id,id:idHash(event.id+':'+admin.id),role:'admin',
                kind:'cancel_requested',bookingAt:now,title,body,bank:'',lockedScreenBody:[name?'예약자: '+name:'',details].filter(Boolean).join(' · ').slice(0,160)});
            if(memberOn){
                const memberDetails=postId?'취소/환불 게시판에 요청이 등록되었습니다.':details;
                stageNotice(tx,{uid,id:idHash(event.id+':'+uid),role:'member',kind:'cancel_requested',bookingAt:now,title:title+' 접수',
                    bank:'',body:[memberDetails,'아직 취소 또는 환불이 완료된 것은 아닙니다.'].join('\n'),
                    lockedScreenBody:'요청이 접수됐어요. 아직 취소 또는 환불이 완료된 것은 아니에요.'});
            }
            return {queued:admins.length>0};
        });
    }
    case 'confirmCancellation': {
        if(!ready()||!await adminRole(uid))throw new HttpsError('permission-denied','관리자만 처리할 수 있습니다.');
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
                if(!record)continue;
                const current=(await db.collection('reservations').doc(slotId).get()).data();
                if(current&&current.status!=='CANCELED'&&removalKey(slotId,current)===removalKey(slotId,previous))continue;
                if(previous.status==='PENDING'&&typeof previous.requestId==='string'){
                    const audit=(await db.collection('_reservationExpiryAudit').doc(idHash(previous.requestId)).get()).data();
                    const expired=expiryCancellation(audit);
                    if(expired&&expired.uid===record.uid&&Math.abs(expired.at-at)<300000&&
                       expired.slots.some(slot=>slot.court===previous.court&&slot.time===previous.time))continue;
                }
                await enqueueCancellation(record,removalKey(slotId,previous));
                count++;
            }
        }
        return {queued:count>0};
    }
    case 'detail': {
        if(!noticeIdOk(data.id))throw new HttpsError('invalid-argument','유효하지 않은 알림입니다.');
        const item=(await inboxFor(uid).doc(data.id).get()).data();
        if(!item||(item.role==='admin'&&!await adminRole(uid)))throw new HttpsError('not-found','이 계정에서 열 수 있는 알림이 아닙니다.');
        const detail={id:data.id,title:item.title,body:item.body,bank:item.bank,kind:item.kind||null,role:item.role};
        if(item.role==='admin'&&item.kind==='refund_requested'&&postIdOk(item.postId))return {...detail,postId:item.postId};
        if(item.role!=='admin'||item.kind!=='received')return detail;
        // A link grants no privileges and performs no booking write.
        if(typeof item.requestId!=='string'||item.requestId.length>200)return {...detail,approval:null};
        const docs=await db.collection('reservations').where('requestId','==',item.requestId).limit(25).get();
        const rows=docs.docs.map(doc=>({id:doc.id,d:doc.data()}));
        return {...detail,approval:approvalTarget(rows,item,Date.now())};
    }
    case 'inbox': {
        const [docs,admin]=await Promise.all([inboxFor(uid).orderBy('bookingAt','desc').limit(20).get(),adminRole(uid)]);
        return {entries:docs.docs.filter(d=>admin||d.data().role!=='admin').map(x=>{
            const {title,body,bank,bookingAt,role,delivery,kind}=x.data();
            return {id:x.id,title,body,bank,bookingAt,role,delivery,kind:kind||null};
        })};
    }
    default: throw new HttpsError('invalid-argument','지원하지 않는 요청입니다.');
    }
});

async function enqueue(base) {
    if(!ready()||base?.center!=='국제'||base?.status!=='PENDING'||base?.paymentUid!=='TRANSFER'||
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
        const admins=prefs.admin ? (await tx.get(db.collection('users').where('isAdmin','==',true).limit(25))).docs.map(d=>d.id):[];
        const bank=(await tx.get(db.doc('settings/global'))).data();
        const expiry=(await tx.get(db.doc('_reservationExpiryControl/policy'))).data();
        const plan=planNotices(group,prefs,admins,bank,expiry);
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
function stageNotice(tx,entry){
    const {uid,id,role,kind,bookingAt,body,lockedScreenBody,bank,title,...target}=entry;
    tx.create(inboxFor(uid).doc(id),{title,body,bank,bookingAt,role,kind,delivery:'queued',...target});
    tx.create(jobs.doc(id),{uid,role,kind,bookingAt,state:'queued',title,lockedScreenBody});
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
        const admins=prefs.admin?(await tx.get(db.collection('users').where('isAdmin','==',true).limit(25))).docs.map(d=>d.id):[];
        const plan=planCancellation(record,key,prefs,admins);
        if(!plan.length)return;
        tx.create(ref,{bookingAt:record.at,total:plan.length});
        for(const entry of plan)stageNotice(tx,entry);
    });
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
            if(data?.status!=='BOOKED'||data.uid!==sample.uid||data.date!==sample.date||data.center!=='국제'||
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
export const enqueueBookingPush=onDocumentWritten({...opt,document:'reservations/{id}'},async event=>{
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
            if(expired&&expired.uid===record.uid&&Math.abs(expired.at-at)<60000&&
               expired.slots.some(slot=>slot.court===before.court&&slot.time===before.time))return;
        }
        await enqueueCancellation(record,removalKey(slotId,before));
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
        const allowed=claim.role!=='admin'||await adminRole(claim.uid);
        if(allowed){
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
    const batch=db.batch();
    batch.update(jobRef,{state:'finished',delivery,accepted,failed,finishedAt:FieldValue.serverTimestamp()});
    batch.update(inboxFor(claim.uid).doc(jobRef.id),{delivery});
    await batch.commit();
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
                tx.update(ref.ref,{state:'finished',delivery:'unknown'});
                tx.update(inboxFor(j.uid).doc(ref.id),{delivery:'unknown'});
            }
        });
    }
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
        if(d.center!=='국제'||d.status!=='PENDING'||d.paymentUid!=='TRANSFER'||!d.requestId||checked.has(d.requestId))continue;
        checked.add(d.requestId);
        await enqueue(d);
    }
});
