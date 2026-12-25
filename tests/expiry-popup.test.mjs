import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const source = readFileSync(new URL('../js/booking-core.js', import.meta.url),'utf8');
const page = readFileSync(new URL('../index.html', import.meta.url),'utf8');
const terms = {sinceMs:1780000000000,minutes:90};
function setup() {
    const context = {};
    context.window = context;
    vm.createContext(context);
    vm.runInContext(source,context);
    return context;
}
test('the real receipt popup keeps the existing summary and adds an approval deadline only for enrolled transfers', () => {
    const c = setup();
    class Element {
        children = [];
        style = {};
        dataset = {};
        setAttribute() {}
        removeAttribute() {}
        remove() {}
        focus() {}
        addEventListener() {}
        append(...elements) { this.children.push(...elements); }
        cloneNode() { return this; }
    }
    const body = new Element();
    const summary = new Element();
    summary.textContent = '2026-12-09 · 2코트 18~20시';
    const elements = {modalInfo:summary,txtPrice:{innerText:'14,000'},dispBank:{textContent:'테스트은행'},dispAcc:{textContent:'000-TEST'}};
    c.document = {body,getElementById:id=>elements[id],createElement:()=>new Element(),createTextNode:text=>text};
    c.isAdmin=false;
    c.currentPayMethod='TRANSFER';
    vm.runInContext(page.match(/function showSuccessAnimation\([\s\S]*?\n\}/)[0],c);
    c.showSuccessAnimation(90);
    const panel = body.children.at(-1).children[0];
    assert.ok(panel.children.includes(summary));
    assert.ok(panel.children.some(el=>el.textContent==='이용 금액 14,000원'));
    const deadline = panel.children.find(el=>el.dataset.bookingExpiryDeadline==='');
    assert.match(deadline.children[0].textContent,/가예약 접수 후 1시간 30분 \(90분\)/);
    assert.match(deadline.children[1],/기한 내 관리자 승인이 없으면 자동취소/);
    c.showSuccessAnimation();
    assert.ok(body.children.at(-1).children[0].children.every(el=>el.dataset.bookingExpiryDeadline===undefined));
    assert.match(c.formatTransferExpiryNotice(15),/접수 후 15분/);
    assert.match(c.formatTransferExpiryNotice(120),/접수 후 2시간 \(120분\)/);
});
test('an unavailable lookup shows a separate warning immediately after the receipt amount', () => {
    const c = setup();
    let message;
    const amount = {insertAdjacentElement(position, warning) {
        assert.equal(position, 'afterend');
        assert.equal(warning.className, 'booking-result-bank');
        message = warning.textContent;
    }};
    c.document = {getElementById(id) {
        assert.equal(id, 'bookingResultDialog');
        return {querySelector(selector) {
            assert.equal(selector, '.booking-result-amount');
            return amount;
        }};
    }, createElement: () => ({})};
    c.showExpiryLookupWarningInReceipt();
    assert.match(message, /자동취소가 적용되지 않습니다/);
});
test('off, card, and unknown venues have no expiry deadline', () => {
    const c = setup();
    const booking = {isAdmin:false,uid:'TRANSFER',center:'국제',expiryTerms:terms};
    assert.equal(c.bookingResultExpiryMinutes(booking),90);
    for (const change of [{expiryTerms:null},{uid:'card-id'},{center:'unknown'},{isAdmin:true}]) {
        assert.equal(c.bookingResultExpiryMinutes({...booking,...change}),null);
    }
});
test('bank transfer confirms a provisional request and only displays the window when enabled', async () => {
    const c = setup();
    Object.assign(c,{
        isAdmin:false,currentCenter:'국제',currentUser:{uid:'synthetic-member'},currentPayMethod:'TRANSFER',
        isBookingPriceReady:()=>true,isAutomationPolicyEnabled:()=>false, selected:[{c:3,t:19},{c:3,t:18}],
        document:{getElementById:id=>({txtPrice:{innerText:'14,000'},hiddenDate:{value:'2026-12-09'},isLocal:{checked:true}})[id]},
        loadConfig:async()=>{},bankName:'테스트은행',bankAccount:'000-TEST',updateBookingSubmitAvailability:()=>{},
        alert:()=>assert.fail('Unexpected alert'),
        fetch:()=>assert.fail('No live requests in this test'),
    });
    c.onRecaptchaSuccess('synthetic-fixture');
    const popups=[];
    c.confirm = msg => {popups.push(msg); return false;};
    c.loadTransferExpiryTerms = async () => null;
    await c.executeBookingPayment();
    const original='📅 2026-12-09\n3코트 18시, 19시\n\n💰 14,000원\n\n테스트은행 000-TEST\n가예약을 신청하시겠습니까?';
    assert.equal(popups[0],original);
    c.loadTransferExpiryTerms = async () => terms;
    await c.executeBookingPayment();
    assert.match(popups[1],/3코트 18시, 19시/);
    assert.match(popups[1],/승인 기한: 가예약 접수 후 1시간 30분 \(90분\)/);
    assert.equal(popups[1].replace(c.formatTransferExpiryNotice(90),''),original);
    c.loadTransferExpiryTerms = async () => undefined;
    c.confirm = msg => {popups.push(msg); return true;};
    c.fetch = async url => {
        assert.equal(url,'/verify-recaptcha');
        return {json:async()=>({success:true})};
    };
    let saved;
    c.saveBook = async (...args) => { saved=args; };
    await c.executeBookingPayment();
    assert.match(popups[2],/승인 기한을 확인하지 못했습니다.*다시 시도/);
    assert.match(popups[2],/자동취소가 적용되지 않습니다/);
    assert.deepEqual(saved,['TRANSFER',undefined,true]);
});

function setupLookup(overrides = {}) {
    return Object.assign(setup(),{
        APP_ENV:{mode:'production'},isAdmin:false,currentCenter:'국제',
        setTimeout,clearTimeout,...overrides,
    });
}
test('deadline transport works without AbortSignal.timeout and retries a cold or failed request', async () => {
    const calls=[];
    const timers=[];
    const c=setupLookup({
        AbortSignal:class {},
        setTimeout:(fn, timeout)=>{timers.push(timeout);return setTimeout(fn,timeout===3000?1:100);},
        fetch:(url,options)=>{
            calls.push({url,options});
            return calls.length===1 ? new Promise(()=>{}) : Promise.resolve({ok:true,json:async()=>({result:terms})});
        },
    });
    assert.deepEqual({...await c.loadTransferExpiryTerms()},terms);
    assert.deepEqual(timers,[3000,6000]);
    assert.equal(calls[1].options.cache,'no-store');
});
test('explicit policy-off remains distinct from network errors, malformed data, or a wrong venue', async () => {
    let calls=0;
    const c=setupLookup({fetch:async()=>{calls++;return {ok:true,json:async()=>({result:null})};}});
    assert.equal(await c.loadTransferExpiryTerms(),null);
    assert.equal(calls,1);
    c.fetch=async()=>{calls++;return {ok:true,json:async()=>({result:{minutes:720}})};};
    assert.equal(await c.loadTransferExpiryTerms(),undefined);
    assert.equal(calls,3);
    c.currentCenter='unknown';
    assert.equal(await c.loadTransferExpiryTerms(),null);
    assert.equal(calls,3);
});
