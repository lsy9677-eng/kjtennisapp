import { initializeApp } from 'firebase-admin/app';
import { FieldValue, Timestamp, getFirestore } from 'firebase-admin/firestore';
import { defineBoolean, defineString } from 'firebase-functions/params';
import { HttpsError, onCall } from 'firebase-functions/v2/https';
import { onSchedule } from 'firebase-functions/v2/scheduler';
import { logger } from 'firebase-functions';
import { POLICY_COLLECTION, AUDIT_COLLECTION, cutoffMillis, policyChange, serializePolicy, cancelGroup, findExpiryCandidates } from './core.mjs';

initializeApp();
const db = getFirestore();
const policyRef = db.collection(POLICY_COLLECTION).doc('policy');
// Do not arm until the production rule checks in the runbook have passed.
const armed = defineBoolean('RESERVATION_EXPIRY_ARMED', { default: false });
const adminUids = defineString('RESERVATION_EXPIRY_ADMIN_UIDS', { default: '' });
const opts = { region: 'asia-northeast3', maxInstances: 2, timeoutSeconds: 60 };
const callableOpts = { ...opts, cors: ['https://tenniskj-app.pages.dev'] };

export const reservationExpiryAdmin = onCall(callableOpts, async (req) => {
    const uid = req.auth?.uid;
    const admins = adminUids.value().split(',').map(x => x.trim()).filter(Boolean);
    if (!uid || !admins.includes(uid)) throw new HttpsError('permission-denied', '자동취소 관리자 권한이 없습니다.');
    const body = req.data;
    switch (body?.action) {
    case 'policy': {
        const doc = await policyRef.get();
        return { ready: armed.value(), ...serializePolicy(doc.data()) };
    }
    case 'save':
        if (body.enabled && !armed.value()) throw new HttpsError('failed-precondition', '서버 검증이 끝나기 전에는 켤 수 없습니다.');
        return db.runTransaction(async txn => {
            const snap = await txn.get(policyRef);
            let patch;
            try { patch = policyChange(snap.data(),{...body,mode:'unapproved'},Timestamp.now()); }
            catch { throw new HttpsError('invalid-argument','입금 기한을 15분 이상 7일 이하로 설정하세요.'); }
            if (patch) txn.set(policyRef, { ...patch, changedBy: uid, changedAt: FieldValue.serverTimestamp() });
            return { ready: armed.value(), ...serializePolicy(patch ?? snap.data()) };
        });
    case 'audit': {
        const snapshot = await db.collection(AUDIT_COLLECTION).orderBy('canceledAt','desc').limit(50).get();
        return { entries: snapshot.docs.map(doc => {
            const {name, date, slots, canceledAt, minutes} = doc.data();
            return {name, date, slots, canceledAtMs: canceledAt?.toMillis() ?? null, minutes};
        }) };
    }
    default: throw new HttpsError('invalid-argument','지원하지 않는 요청입니다.');
    }
});

export const reservationExpiryTerms = onCall(callableOpts, async () => {
    if (!armed.value()) return null;
    const p = serializePolicy((await policyRef.get()).data());
    return p.enabled && p.mode === 'unapproved' ? { sinceMs:p.activeSinceMs, minutes:p.minutes } : null;
});

export const sweepExpiredBankReservations = onSchedule(
    { ...opts, maxInstances: 1, timeoutSeconds: 120, schedule: '*/30 * * * *', timeZone: 'Asia/Seoul', retryCount: 0 },
    async () => {
        if (!armed.value()) return;
        const now = Date.now();
        const policy = (await policyRef.get()).data();
        const cutoff = policy ? cutoffMillis(policy, now) : null;
        if (cutoff === null) return;
        // The index narrows discovery only. The same cancellation transaction
        // still re-reads the policy, all request slots, payment state and locks.
        const candidates = findExpiryCandidates(db, policy, Timestamp.fromMillis(cutoff), now);
        let checked = 0, canceled = 0, errors = 0;
        for await (const requestId of candidates) {
            checked++;
            try { if (await cancelGroup(db, requestId, Date.now(), FieldValue)) canceled++; }
            catch { errors++; }
        }
        logger.info('Reservation expiry job finished', { inspectedRequests: checked, indexedDiscovery: true, canceled, errors });
        if (errors) throw new Error('Some expiry transactions failed; noncommitted reservations were retained');
    }
);
