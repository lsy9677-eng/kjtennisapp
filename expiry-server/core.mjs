/* Conservative scheduled expiry for new, explicitly scoped bank-transfer requests. */
import { createHash } from 'node:crypto';

export const CENTER = '국제'; // legacy export
export const VENUE_COURTS = Object.freeze({'국제':8,'능동':8,'동부':7,'원도심':4});
const maxCourts=center=>Object.hasOwn(VENUE_COURTS,center)?VENUE_COURTS[center]:0;
export const expiryVenueDoc=center=>'venue_'+center;
// Common settings affect all venues. Only the developer or an explicit all-four
// admin may mutate them; a legacy allowlist remains valid for read-only access.
export function expiryAdminAccess(profile, auth, center, legacyAdminUids=[]) {
    const known=Object.hasOwn(VENUE_COURTS,center);
    const isAdmin=known&&!!auth?.uid&&profile?.isAdmin===true;
    const ids=profile?.managedCenters;
    const allFour=isAdmin&&Array.isArray(ids)&&ids.length===4&&
        Object.keys(VENUE_COURTS).every(venue=>ids.includes(venue));
    const developer=isAdmin&&auth?.token?.email==='canyone2@korea.com';
    const common=developer||allFour;
    const assigned=isAdmin&&(Array.isArray(ids)?ids.includes(center):center==='국제');
    const canRead=common||(assigned&&(center!=='국제'||legacyAdminUids.includes(auth.uid)));
    return { canRead, canSave: center==='국제'?common:(common||assigned) };
}

export function effectiveExpiryPolicy(shared,local){
    if(local?.policyMode==='custom')return local;
    if(!shared)return null;
    const selected=local?.selectedAt;
    // Each switch to shared begins a new enrollment cohort: never reactivate
    // an older reservation merely because a venue changes operating mode.
    const since=typeof selected?.toMillis==='function'&&(!shared.activeSince||selected.toMillis()>shared.activeSince.toMillis())?selected:shared.activeSince;
    return {...shared,activeSince:since};
}
export const REASON = 'UNCONFIRMED_BANK_TRANSFER_TIMEOUT';
export const MINUTES_MIN = 15;
export const MINUTES_MAX = 10080;
export const POLICY_COLLECTION = '_reservationExpiryControl';
export const AUDIT_COLLECTION = '_reservationExpiryAudit';

function millis(value) {
    return typeof value?.toMillis === 'function' ? value.toMillis() : NaN;
}
export function validMinutes(n) {
    return Number.isInteger(n) && n >= MINUTES_MIN && n <= MINUTES_MAX;
}
export function serializePolicy(policy = {}) {
    return {
        enabled: policy.enabled === true && validMinutes(policy.minutes) &&
            ['reviewed', 'unapproved'].includes(policy.mode) && Number.isFinite(millis(policy.activeSince)),
        minutes: validMinutes(policy.minutes) ? policy.minutes : 120,
        mode: policy.mode === 'unapproved' ? 'unapproved' : 'reviewed',
        activeSinceMs: millis(policy.activeSince) || null,
        reviewedThroughMs: millis(policy.reviewedThrough) || null
    };
}
// A policy change starts a new cohort, never applies a shorter deadline retroactively,
// and never reactivates old reservations after the administrator switches the feature back on.
export function policyChange(previous, input, now) {
    if (!input || typeof input.enabled !== 'boolean' || !validMinutes(input.minutes) ||
        !['reviewed','unapproved'].includes(input.mode)) throw new Error('INVALID_POLICY');
    const old = serializePolicy(previous ?? {});
    if (old.enabled === input.enabled && old.minutes === input.minutes && old.mode === input.mode) return null;
    return { enabled: input.enabled, minutes: input.minutes, mode: input.mode,
        activeSince: input.enabled ? now : null, reviewedThrough: null };
}

export function cutoffMillis(policy, now) {
    const p = serializePolicy(policy);
    if (!p.enabled) return null;
    const due = now - p.minutes * 60_000;
    // Reviewed mode requires a deliberate administrator reconciliation and approval of payments.
    // Reconciliation only releases reservations already due at the time of that reconciliation.
    const cutoff = p.mode === 'reviewed' ? Math.min(due, p.reviewedThroughMs ?? -Infinity) : due;
    return cutoff >= p.activeSinceMs ? cutoff : null;
}
function slotKey(d) {
    return [d.center, d.date, Number(d.court), Number(d.time)].join('_');
}
function startMs(d) {
    if (typeof d.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(d.date) ||
        !Number.isInteger(d.time) || d.time < 0 || d.time > 23) return NaN;
    return Date.parse(d.date + 'T' + String(d.time).padStart(2,'0') + ':00:00+09:00');
}
export function auditId(id) {
    return createHash('sha256').update(id).digest('hex');
}
export function assessGroup(rows, policy, now) {
    const cutoff = cutoffMillis(policy, now);
    if (cutoff === null || !rows.length || rows.length > 24) return null;
    const first = rows[0].data;
    if (!maxCourts(first.center) || typeof first.requestId !== 'string' || !first.requestId || first.requestId.length > 200 ||
        typeof first.uid !== 'string' || !first.uid || first.uid === 'guest' ||
        first.requestSlotCount !== rows.length || typeof first.name !== 'string' || !first.name) return null;
    const slots = new Set();
    for (const { id, data: d, hasLock } of rows) {
        const at = millis(d.at);
        if (d.requestId !== first.requestId || d.uid !== first.uid || d.date !== first.date ||
            d.requestSlotCount !== rows.length || d.center !== first.center ||
            d.status !== 'PENDING' || d.paymentUid !== 'TRANSFER' ||
            d.actorRole !== 'USER' || d.source !== 'WEB_APP_V10' ||
            d.expiryConsentRequestId !== d.requestId || d.expiryPolicySinceMs !== millis(policy.activeSince) || d.expiryMinutes !== policy.minutes ||
            d.approvedAt || d.paidAt || d.paymentConfirmedAt || d.paymentStatus ||
            d.expiryHold === true || hasLock ||
            !Number.isInteger(d.court) || d.court < 1 || d.court > maxCourts(d.center) ||
            at !== millis(first.at) || !(at >= millis(policy.activeSince) && at <= cutoff) ||
            !(startMs(d) > now) || id !== slotKey(d) || slots.has(id)) return null;
        slots.add(id);
    }
    return { requestId: first.requestId, uid: first.uid, name: first.name, center: first.center,
        date: first.date, submittedAt: first.at, dueAtMs: millis(first.at) + policy.minutes * 60_000,
        minutes: policy.minutes, mode: policy.mode, reason: REASON,
        slots: rows.map(({data}) => ({ court: data.court, time: data.time }))
            .sort((a,b) => a.court - b.court || a.time - b.time) };
}

export async function cancelGroup(db, requestId, now, clock) {
    const policyRef = db.collection(POLICY_COLLECTION).doc('policy');
    const auditRef = db.collection(AUDIT_COLLECTION).doc(auditId(requestId));
    const query = db.collection('reservations').where('requestId','==',requestId).limit(25);
    return db.runTransaction(async txn => {
        const shared = (await txn.get(policyRef)).data();
        if ((await txn.get(auditRef)).exists) return false;
        const result = await txn.get(query);
        if (result.empty || result.size > 24) return false;
        const rows = result.docs.map(doc => ({ id: doc.id, data: doc.data() }));
        const center=rows[0]?.data?.center;
        if(!maxCourts(center))return false;
        const local=center==='국제'?null:(await txn.get(db.collection(POLICY_COLLECTION).doc(expiryVenueDoc(center)))).data();
        const policy=effectiveExpiryPolicy(shared,local);
        if (!policy || cutoffMillis(policy, now) === null) return false;
        if (!assessGroup(rows, policy, now)) return false;
        const locks = await txn.getAll(...result.docs.map(doc => db.collection('slot_locks').doc(doc.id)));
        rows.forEach((row,i) => { row.hasLock = locks[i].exists; });
        const entry = assessGroup(rows, policy, now);
        if (!entry) return false;
        txn.create(auditRef, { ...entry, canceledAt: clock.serverTimestamp() });
        result.docs.forEach(doc => txn.delete(doc.ref));
        return true;
    });
}


// These equalities are all already required by assessGroup. Do not use absence
// of payment/approval fields as Firestore filters: missing fields are not null.
export async function* findExpiryCandidates(db, policy, cutoff, startedAt, now = Date.now, centers=Object.keys(VENUE_COURTS)) {
    const pageSize = 100, timeLimitMs = 95_000;
    const base = db.collection('reservations')
        .where('center', 'in', centers)
        .where('status', '==', 'PENDING')
        .where('paymentUid', '==', 'TRANSFER')
        .where('actorRole', '==', 'USER')
        .where('source', '==', 'WEB_APP_V10')
        .where('expiryPolicySinceMs', '==', millis(policy.activeSince))
        .where('expiryMinutes', '==', policy.minutes)
        .where('at', '>=', policy.activeSince)
        .where('at', '<=', cutoff)
        .orderBy('at', 'desc').select('at', 'requestId').limit(pageSize);
    const checked = new Set();
    let cursor;
    for (let page = 0; page < 8 && now() - startedAt < timeLimitMs; page++) {
        // Do not silently fall back to scanning all reservations if the index is missing.
        const result = await (cursor ? base.startAfter(cursor) : base).get();
        for (const doc of result.docs) {
            if (now() - startedAt >= timeLimitMs) return;
            const { requestId } = doc.data();
            if (typeof requestId !== 'string' || !requestId || requestId.length > 200 || checked.has(requestId)) continue;
            checked.add(requestId);
            yield requestId;
        }
        if (result.size < pageSize) return;
        cursor = result.docs.at(-1);
    }
}
