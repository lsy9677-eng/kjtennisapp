import {initializeApp} from 'firebase-admin/app';
import {FieldValue,Timestamp,getFirestore} from 'firebase-admin/firestore';
import {getMessaging} from 'firebase-admin/messaging';
import {defineBoolean,defineString} from 'firebase-functions/params';
import {onCall,HttpsError} from 'firebase-functions/v2/https';
import {onDocumentWritten,onDocumentCreated} from 'firebase-functions/v2/firestore';
import {onSchedule} from 'firebase-functions/v2/scheduler';
import {idHash,normalizeSettings,changeSettings,pendingGroup,planNotices} from './core.mjs';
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
const sendOptions=(t,body,tag,title,url=APP+'?notice=1')=>({
  token:t,
  webpush:{headers:{TTL:'1800'},notification:{title,body,tag,icon:APP+'abc-192.png'},
      fcmOptions:{link:url}},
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
    case 'inbox': {
        const [docs,admin]=await Promise.all([inboxFor(uid).orderBy('bookingAt','desc').limit(20).get(),adminRole(uid)]);
        return {entries:docs.docs.filter(d=>admin||d.data().role!=='admin').map(x=>{
            const {title,body,bank,bookingAt,role,delivery}=x.data();
            return {id:x.id,title,body,bank,bookingAt,role,delivery};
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
        for(const entry of plan){
            const {uid,id,role,bookingAt,body,lockedScreenBody,bank:account,title}=entry;
            tx.create(inboxFor(uid).doc(id),{title,body,bank:account,bookingAt,role,delivery:'queued'});
            tx.create(jobs.doc(id),{uid,role,bookingAt,state:'queued',title,lockedScreenBody});
        }
    });
}
export const enqueueBookingPush=onDocumentWritten({...opt,document:'reservations/{id}'},async event=>{
    const before=event.data?.before.data(), after=event.data?.after.data();
    if(!after||before?.requestId===after.requestId)return;
    await enqueue(after);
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
                    await getMessaging().send(sendOptions(d.token,claim.lockedScreenBody,'booking-'+jobRef.id,claim.title));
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
