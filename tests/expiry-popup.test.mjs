import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const source = readFileSync(new URL('../js/booking-core.js', import.meta.url),'utf8');
const message = '가예약 신청되었습니다. 입금 확인 후 최종 승인됩니다.';
const terms = {sinceMs:1780000000000,minutes:90};
function setup() {
    const context = {};
    context.window = context;
    vm.createContext(context);
    vm.runInContext(source,context);
    return context;
}
test('completed enrolled bank reservation shows the booked date, slots, fee and approval window', () => {
    const c = setup();
    const result = c.formatBookingCompletion({isAdmin:false,uid:'TRANSFER',center:'국제',date:'2026-12-09',courtSummary:'2코트 18~20시',amount:'14,000',expiryTerms:terms});
    assert.match(result,/2026-12-09\n2코트 18~20시\n💰 14,000원/);
    assert.match(result,/가예약 접수 후 1시간 30분 \(90분\)/);
    assert.match(result,/입금했더라도 기한 내 관리자 승인이 없으면 자동취소/);
    assert.match(c.formatTransferExpiryNotice(15),/접수 후 15분/);
    assert.match(c.formatTransferExpiryNotice(120),/접수 후 2시간 \(120분\)/);
});
test('off, card, and other venues retain the existing completion text', () => {
    const c = setup();
    const booking = {isAdmin:false,uid:'TRANSFER',center:'국제',expiryTerms:terms};
    for(const change of [{expiryTerms:null},{uid:'card-id'},{center:'동부'}]) {
        assert.equal(c.formatBookingCompletion({...booking,...change}),message);
    }
    assert.equal(c.formatBookingCompletion({...booking,isAdmin:true}),'예약이 완료되었습니다.');
});
test('bank transfer confirmation retains the old popup verbatim when off and adds the same approval window when on', async () => {
    const c = setup();
    Object.assign(c,{
        isAdmin:false,currentUser:{uid:'synthetic-member'},currentPayMethod:'TRANSFER',
        isBookingPriceReady:()=>true,isAutomationPolicyEnabled:()=>false, selected:[{c:3,t:19},{c:3,t:18}],
        document:{getElementById:id=>({txtPrice:{innerText:'14,000'},hiddenDate:{value:'2026-12-09'}})[id]},
        bankName:'테스트은행',bankAccount:'000-TEST',updateBookingSubmitAvailability:()=>{},
        alert:()=>assert.fail('Unexpected alert'),
        fetch:()=>assert.fail('No live requests in this test'),
    });
    c.onRecaptchaSuccess('synthetic-fixture');
    const popups=[];
    c.confirm = msg => {popups.push(msg); return false;};
    c.loadTransferExpiryTerms = async () => null;
    await c.executeBookingPayment();
    const original='📅 2026-12-09\n3코트 18시, 19시\n\n💰 14,000원\n\n테스트은행 000-TEST로 입금하시겠습니까?';
    assert.equal(popups[0],original);
    c.loadTransferExpiryTerms = async () => terms;
    await c.executeBookingPayment();
    assert.match(popups[1],/3코트 18시, 19시/);
    assert.match(popups[1],/승인 기한: 가예약 접수 후 1시간 30분 \(90분\)/);
    assert.equal(popups[1].replace(c.formatTransferExpiryNotice(90),''),original);
});
