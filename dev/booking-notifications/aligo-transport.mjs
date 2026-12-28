import { mobileNumber } from './sms-policy.mjs';

const SEND = 'https://apis.aligo.in/send/';
const MID = /^[1-9][0-9]{0,19}$/;
const result = (state, more={}) => ({state,...more});

// Intended for the authenticated server, not for a client or public route. This
// module is not included by the production app or Firebase Functions config.
export function createAligoTransport({ credentials, allowLive = false, fetchImpl = fetch } = {}) {
    const {userId, apiKey, sender, accountLabel} = credentials ?? {};
    const from = typeof sender === 'string' && /^[0-9 -]+$/.test(sender) ? sender.replace(/[- ]/g,'') : '';
    const ready = !!(userId && apiKey && /^0\d{7,10}$/.test(from) && typeof accountLabel === 'string' && accountLabel.length > 0);
    async function send(job, {mode='preview'} = {}) {
        if (!['preview','provider-test','live'].includes(mode)) return result('blocked',{reason:'mode_not_allowed'});
        const to = mobileNumber(job?.to);
        if (job?.state !== 'queued' || !to || typeof job.text !== 'string' || !job.text.trim() ||
            Buffer.byteLength(job.text, 'utf8') > 2000 || [...job.text].some(c=>c !== '\n' && /[\p{Cc}\p{Cf}]/u.test(c))) {
            return result('blocked',{reason:'invalid_message'});
        }
        if (mode === 'preview') return result('preview',{ready});
        if (mode === 'live' && allowLive !== true) return result('blocked',{reason:'live_disabled'});
        if (!ready) return result('blocked',{reason:'provider_unconfigured'});
        const form = new URLSearchParams({user_id:userId, key:apiKey, sender:from, receiver:to,
            msg:job.text, testmode_yn:mode==='provider-test'?'Y':'N'});
        // Do not retry a timeout, redirect or lost reply: provider may have accepted
        // the first request. Keep an unknown entry for reconciliation instead.
        try {
            const response = await fetchImpl(SEND, {method:'POST', body:form, redirect:'error',
                signal:AbortSignal.timeout(8000)});
            if (!response.ok) return result('unknown',{reason:'provider_http'});
            const data = await response.json();
            if (typeof data?.result_code === 'number' || typeof data?.result_code === 'string') {
                const code = Number(data.result_code);
                if (Number.isSafeInteger(code) && code < 0) return result('rejected',{code});
                if (code === 1 && Number(data.success_cnt) === 1 && Number(data.error_cnt) === 0 &&
                    MID.test(String(data.msg_id ?? ''))) {
                    return result(mode==='provider-test'?'test_accepted':'accepted',{
                        providerMessageId:String(data.msg_id), accountLabel
                    });
                }
            }
        } catch (_) { /* Do not log transport errors that can contain sensitive values. */ }
        return result('unknown',{reason:'provider_unconfirmed'});
    }
    return Object.freeze({ready, send});
}
