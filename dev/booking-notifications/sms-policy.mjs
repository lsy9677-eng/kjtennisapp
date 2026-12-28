import { createHash } from 'node:crypto';

const AUDIENCES = ['booker', 'admin'];
export const EMPTY_SMS_SETTINGS = Object.freeze({
    booker: Object.freeze({ enabled: false, notBeforeMs: null, note: '' }),
    admin: Object.freeze({ enabled: false, notBeforeMs: null, note: '' }),
});
const kst = new Intl.DateTimeFormat('ko-KR', {
    timeZone: 'Asia/Seoul', month: 'numeric', day: 'numeric',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
});
const oneLine = (value, max) => typeof value === 'string'
    ? value.trim().replace(/[\s\p{Cc}\p{Cf}]+/gu, ' ').slice(0, max) : '';
export function mobileNumber(input) {
    if (typeof input !== 'string' || !/^[0-9 -]+$/.test(input)) return null;
    const n = input.replace(/[- ]/g, '');
    return /^010[0-9]{8}$/.test(n) ? n : null;
}
export function updateSmsSettings(previous, patch, serverNowMs) {
    if (!Number.isSafeInteger(serverNowMs) || serverNowMs <= 0 || !patch || typeof patch !== 'object') throw Error('Invalid settings');
    const next = {};
    for (const audience of AUDIENCES) {
        const old = previous?.[audience] ?? EMPTY_SMS_SETTINGS[audience];
        if (!Object.hasOwn(patch, audience)) {
            next[audience] = old;
            continue;
        }
        const p = patch[audience];
        if (!p || typeof p.enabled !== 'boolean' || typeof p.note !== 'string' || p.note.length > 100) throw Error('Invalid settings');
        next[audience] = {
            enabled: p.enabled,
            notBeforeMs: p.enabled ? (old.enabled && Number.isSafeInteger(old.notBeforeMs) ? old.notBeforeMs : serverNowMs) : null,
            note: oneLine(p.note, 100),
        };
    }
    return next;
}

// Takes data already verified and assembled server-side from the committed booking,
// verified account/administrator directory, and trusted venue and expiry settings.
// Never pass a browser payload as this object.
export function bookingSmsJobs(settings, booking) {
    if (!booking || typeof booking.id !== 'string' || !/^[A-Za-z0-9_-]{1,200}$/.test(booking.id) ||
        booking.center !== '국제' || booking.status !== 'PENDING' || booking.payment !== 'TRANSFER' ||
        !Number.isSafeInteger(booking.submittedAtMs) || !/^\d{4}-\d{2}-\d{2}$/.test(booking.date)) return [];
    const slots = oneLine(booking.slotSummary, 150);
    if (!slots) return [];
    const lines = ['[국제테니스장] 가예약 접수', booking.date+' '+slots];
    if (Number.isSafeInteger(booking.amountWon) && booking.amountWon > 0) {
        lines.push('금액 '+booking.amountWon.toLocaleString('ko-KR')+'원');
    }
    if (Number.isSafeInteger(booking.approvalDeadlineMs) && booking.approvalDeadlineMs >= booking.submittedAtMs + 900_000 &&
        booking.approvalDeadlineMs <= booking.submittedAtMs + 604_800_000) {
        lines.push('승인 기한 '+kst.format(booking.approvalDeadlineMs)+' (한국시간)');
    }
    const bank = oneLine(booking.bank, 35), account = oneLine(booking.account, 50);
    return AUDIENCES.flatMap(audience => {
        const pref = settings?.[audience];
        if (pref?.enabled !== true || !Number.isSafeInteger(pref.notBeforeMs) || booking.submittedAtMs < pref.notBeforeMs) return [];
        const to = mobileNumber(booking.recipients?.[audience]);
        const key = createHash('sha256').update(['kjtennis', 'booking-received', booking.id, audience, 'sms'].join(':')).digest('hex');
        if (!to) return [{key, audience, state:'needs_review', reason:'invalid_recipient'}];
        if (audience === 'booker' && (!bank || !account)) {
            return [{key, audience, state:'needs_review', reason:'missing_account'}];
        }
        const extra = audience === 'booker' ? '입금 '+bank+' '+account : '예약자 '+(oneLine(booking.bookerName, 50) || '예약 현황에서 확인');
        const note = oneLine(pref.note, 100);
        return [{key, audience, state:'queued', to, text:[...lines, extra, ...(note ? [note] : [])].join('\n')}];
    });
}
