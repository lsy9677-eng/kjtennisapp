import { initializeApp } from 'firebase-admin/app';
import { FieldValue, Timestamp, getFirestore } from 'firebase-admin/firestore';
import { defineBoolean, defineString } from 'firebase-functions/params';
import { HttpsError, onCall } from 'firebase-functions/v2/https';
import { onSchedule } from 'firebase-functions/v2/scheduler';
import { logger } from 'firebase-functions';
import { POLICY_COLLECTION, AUDIT_COLLECTION, cutoffMillis, policyChange, serializePolicy, cancelGroup, findExpiryCandidates, VENUE_COURTS, expiryVenueDoc, effectiveExpiryPolicy } from './core.mjs';

initializeApp();
const db = getFirestore();
const policyRef = db.collection(POLICY_COLLECTION).doc('policy');
const known=center=>typeof center==='string'&&Object.hasOwn(VENUE_COURTS,center);
const localRef=center=>db.collection(POLICY_COLLECTION).doc(expiryVenueDoc(center));
async function effectivePolicy(center){
    const shared=(await policyRef.get()).data();
    const local=center==='국제'?null:(await localRef(center).get()).data();
    return effectiveExpiryPolicy(shared,local);
}
// Do not arm until the production rule checks in the runbook have passed.
const armed = defineBoolean('RESERVATION_EXPIRY_ARMED', { default: false });
const adminUids = defineString('RESERVATION_EXPIRY_ADMIN_UIDS', { default: '' });
const opts = { region: 'asia-northeast3', maxInstances: 2, timeoutSeconds: 60 };
const callableOpts = { ...opts, cors: ['https://tenniskj-app.pages.dev'] };

export const reservationExpiryAdmin = onCall(callableOpts, async (req) => {
    const uid = req.auth?.uid,body=req.data||{},center=body.center||'국제';
    if(!known(center)||!uid)throw new HttpsError('permission-denied','자동취소 관리자 권한이 없습니다.');
    const admins = adminUids.value().split(',').map(x => x.trim()).filter(Boolean);
    const profile=(await db.collection('users').doc(uid).get()).data();
    const global=profile?.isAdmin===true&&req.auth.token.email==='canyone2@korea.com';
    const assigned=profile?.isAdmin===true&&(Array.isArray(profile.managedCenters)?profile.managedCenters.includes(center):center==='국제');
    if(!global&&!(center==='국제'?admins.includes(uid)&&assigned:assigned))throw new HttpsError('permission-denied','담당 구장의 자동취소 설정만 이용할 수 있습니다.');
    switch (body?.action) {
    case 'policy': {
        const shared=(await policyRef.get()).data(),local=center==='국제'?null:(await localRef(center).get()).data();
        return {ready:armed.value(),policyMode:center==='국제'?'global':local?.policyMode==='custom'?'custom':'shared',center,...serializePolicy(effectiveExpiryPolicy(shared,local)||{})};
    }
    case 'save':
        if (body.enabled && !armed.value()) throw new HttpsError('failed-precondition', '서버 검증이 끝나기 전에는 켤 수 없습니다.');
        return db.runTransaction(async txn => {
            const shared=(await txn.get(policyRef)).data();
            if(center==='국제'&&!global){
                const config=(await txn.get(db.collection('settings').doc('global'))).data()||{};
                if(Object.hasOwn(profile,'managedCenters')||['능동','동부','원도심'].some(c=>config.centerVisibility?.[c]===true&&config.centerPublicationApprovals?.[c]===true))throw new HttpsError('permission-denied','공통 정책은 통합 관리자만 변경할 수 있습니다.');
            }
            const ref=center==='국제'?policyRef:localRef(center);
            const local=center==='국제'?null:(await txn.get(ref)).data();
            const now=Timestamp.now();
            if(center!=='국제'&&body.policyMode==='shared'){
                const next=local?.policyMode==='custom'?{policyMode:'shared',selectedAt:now}:local||{policyMode:'shared'};
                if(local?.policyMode!=='shared')txn.set(ref,{...next,changedBy:uid,changedAt:FieldValue.serverTimestamp()});
                return {ready:armed.value(),center,policyMode:'shared',...serializePolicy(effectiveExpiryPolicy(shared,next)||{})};
            }
            if(center!=='국제'&&body.policyMode!=='custom')throw new HttpsError('invalid-argument','구장 운영 방식을 선택하세요.');
            // Existing common policy remains separately controlled by the legacy allowlist.
            if(center==='국제'&&!global&&!admins.includes(uid))throw new HttpsError('permission-denied','공통 자동취소 설정 권한이 없습니다.');
            const prev=center==='국제'?shared:local?.policyMode==='custom'?local:null;
            let patch;
            try { patch = policyChange(prev,{...body,mode:'unapproved'},now); }
            catch { throw new HttpsError('invalid-argument','입금 기한을 15분 이상 7일 이하로 설정하세요.'); }
            const result=patch??prev??{enabled:false,minutes:body.minutes,mode:'unapproved',activeSince:null,reviewedThrough:null};
            if(patch||!prev)txn.set(ref,{...result,...(center==='국제'?{}:{policyMode:'custom',selectedAt:now}),changedBy:uid,changedAt:FieldValue.serverTimestamp()});
            return {ready:armed.value(),center,policyMode:center==='국제'?'global':'custom',...serializePolicy(result)};
        });
    case 'audit': {
        const snapshot = await db.collection(AUDIT_COLLECTION).where('center','==',center).orderBy('canceledAt','desc').limit(50).get();
        return { entries: snapshot.docs.map(doc => {
            const {name, date, slots, canceledAt, minutes,center} = doc.data();
            return {name, date,center, slots, canceledAtMs: canceledAt?.toMillis() ?? null, minutes};
        }) };
    }
    default: throw new HttpsError('invalid-argument','지원하지 않는 요청입니다.');
    }
});

export const reservationExpiryTerms = onCall(callableOpts, async req => {
    if (!armed.value()) return null;
    const center=req.data?.center||'국제';if(!known(center))return null;
    const p = serializePolicy(await effectivePolicy(center)||{});
    return p.enabled && p.mode === 'unapproved' ? { sinceMs:p.activeSinceMs, minutes:p.minutes } : null;
});

export const sweepExpiredBankReservations = onSchedule(
    { ...opts, maxInstances: 1, timeoutSeconds: 120, schedule: '*/30 * * * *', timeZone: 'Asia/Seoul', retryCount: 0 },
    async () => {
        if (!armed.value()) return;
        const now = Date.now();
        const shared=(await policyRef.get()).data();
        const centers=Object.keys(VENUE_COURTS);
        const locals=await db.getAll(...centers.filter(c=>c!=='국제').map(localRef));
        const cohorts=new Map();
        for(const center of centers){
            const local=center==='국제'?null:locals.find(d=>d.id===expiryVenueDoc(center))?.data();
            const policy=effectiveExpiryPolicy(shared,local);
            const cutoff=policy?cutoffMillis(policy,now):null;
            if(cutoff===null)continue;
            const key=JSON.stringify([policy.activeSince.toMillis(),policy.minutes,policy.mode,cutoff]);
            if(!cohorts.has(key))cohorts.set(key,{policy,cutoff,centers:[]});
            cohorts.get(key).centers.push(center);
        }
        let checked=0,canceled=0,errors=0;
        for(const {policy,cutoff,centers} of cohorts.values()){
            if(Date.now()-now>=95000)break;
            const candidates=findExpiryCandidates(db,policy,Timestamp.fromMillis(cutoff),now,Date.now,centers);
            for await(const requestId of candidates){
                checked++;
                try{if(await cancelGroup(db,requestId,Date.now(),FieldValue))canceled++;}
                catch{errors++;}
            }
        }
        logger.info('Reservation expiry job finished', { inspectedRequests: checked, indexedDiscovery: true, canceled, errors });
        if (errors) throw new Error('Some expiry transactions failed; noncommitted reservations were retained');
    }
);
