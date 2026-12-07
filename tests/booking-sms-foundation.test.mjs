import test from 'node:test';
import assert from 'node:assert/strict';
import {EMPTY_SMS_SETTINGS,updateSmsSettings,bookingSmsJobs} from '../dev/booking-notifications/sms-policy.mjs';
import {createAligoTransport} from '../dev/booking-notifications/aligo-transport.mjs';
const at = Date.parse('2026-12-07T03:00:00Z');
const fixture = {id:'test-booking',center:'국제',status:'PENDING',payment:'TRANSFER',
    submittedAtMs:at,date:'2026-12-09',slotSummary:'1코트 18~20시',amountWon:14000,
    bank:'예시은행',account:'테스트계좌',bookerName:'가상회원',
    recipients:{booker:'010-0000-0000',admin:'010-0000-0001'}};
const on = (id, atMs=at) => updateSmsSettings(EMPTY_SMS_SETTINGS, {[id]:{enabled:true,note:'예시 안내'}},atMs);
test('SMS is off by default and each audience can be enabled or disabled separately',()=>{
    assert.deepEqual(bookingSmsJobs(EMPTY_SMS_SETTINGS,fixture),[]);
    const bookerOnly=on('booker');
    const both=updateSmsSettings(bookerOnly,{admin:{enabled:true,note:''}},at);
    assert.deepEqual(bookingSmsJobs(bookerOnly,fixture).map(j=>j.audience),['booker']);
    assert.deepEqual(bookingSmsJobs(both,fixture).map(j=>j.audience),['booker','admin']);
    assert.deepEqual(bookingSmsJobs(updateSmsSettings(both,{booker:{enabled:false,note:''}},at),fixture).map(j=>j.audience),['admin']);
    assert.deepEqual(bookingSmsJobs(on('admin',at+1),fixture),[]);
    assert.deepEqual(bookingSmsJobs(both,{...fixture,payment:'CARD'}),[]);
    assert.deepEqual(bookingSmsJobs(both,{...fixture,status:'BOOKED'}),[]);
});
test('known bank and deadline appear only where applicable; job keys stay stable',()=>{
    const b=on('booker');
    const job=bookingSmsJobs(b,fixture)[0];
    assert.match(job.text,/예시은행 테스트계좌/);
    assert.doesNotMatch(job.text,/승인 기한/);
    const withDeadline=bookingSmsJobs(b,{...fixture,approvalDeadlineMs:at+7_200_000})[0];
    assert.match(withDeadline.text,/14:00/);
    assert.equal(withDeadline.key,job.key);
    assert.doesNotMatch(bookingSmsJobs(on('admin'),fixture)[0].text,/테스트계좌/);
    assert.equal(bookingSmsJobs(b,{...fixture,recipients:{booker:'010-0000-0000,010-0000-0001'}})[0].state,'needs_review');
    assert.equal(bookingSmsJobs(b,{...fixture,bank:''})[0].reason,'missing_account');
});
const credential = {userId:'synthetic-user', apiKey:'synthetic-key', sender:'02-000-0000', accountLabel:'fixture-230'};
const queued = {state:'queued', to:'010-0000-0000', text:'가예약 테스트'};
test('preview and disabled live mode make no outbound request',async()=>{
    const transport=createAligoTransport({credentials:credential,fetchImpl:()=>{throw Error('network must not run');}});
    assert.deepEqual(await transport.send(queued),{state:'preview',ready:true});
    assert.deepEqual(await transport.send(queued,{mode:'live'}),{state:'blocked',reason:'live_disabled'});
});
test('provider test is explicitly non-billing; account credentials are replaceable without policy changes',async()=>{
    const provider=async (url,opt)=>{
        assert.equal(url,'https://apis.aligo.in/send/');
        assert.equal(opt.redirect,'error');
        assert.equal(opt.body.get('testmode_yn'),'Y');
        assert.equal(opt.body.get('receiver'),'01000000000');
        return {ok:true,json:async()=>({result_code:1,success_cnt:1,error_cnt:0,msg_id:1234})};
    };
    for(const accountLabel of ['fixture-230','fixture-association']) {
        const transport=createAligoTransport({credentials:{...credential,accountLabel},fetchImpl:provider});
        assert.deepEqual(await transport.send(queued,{mode:'provider-test'}),{state:'test_accepted',providerMessageId:'1234',accountLabel});
    }
});
test('transport failure is unknown and is not retried automatically or mistaken for delivery',async()=>{
    let calls=0;
    const transport=createAligoTransport({credentials:credential,allowLive:true,
        fetchImpl:async()=>{calls++;throw Error('sensitive mock');}});
    assert.deepEqual(await transport.send(queued,{mode:'live'}),{state:'unknown',reason:'provider_unconfirmed'});
    assert.equal(calls,1);
    const ambiguous=createAligoTransport({credentials:credential,allowLive:true,
        fetchImpl:async()=>({ok:true,json:async()=>({result_code:1,success_cnt:1,error_cnt:0})})});
    assert.equal((await ambiguous.send(queued,{mode:'live'})).state,'unknown');
});
