import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {execFileSync} from 'node:child_process';
const source=file=>fs.readFileSync(new URL('../'+file,import.meta.url),'utf8').replace(/\r\n/g,'\n');
const original=file=>execFileSync('git',['show','3b5bb59:'+file],{encoding:'utf8'}).replace(/\r\n/g,'\n');
test('reservation policies, stored fields and payment-provider body remain unchanged around 429 recovery',()=>{
    const schedule=source('js/reservation-data.js');
    const baseSchedule=original('js/reservation-data.js');
    // Grid painting and admin selection can change; the conflict checks and fetch/cache path may not.
    const betweenText=(text,start,end)=>text.slice(text.indexOf(start),text.indexOf(end));
    assert.equal(betweenText(schedule,'async function hasRecurringConflict','async function loadDB'),
        betweenText(baseSchedule,'async function hasRecurringConflict','async function loadDB'));
    const fetchStart='        const currentDayNum = new Date(date).getDay();';
    const fetchEnd="        if (document.getElementById('hiddenDate').value!==date";
    assert.equal(betweenText(schedule,fetchStart,fetchEnd)
        .replace(/        if \(revision !== courtCacheRevision\) \{[\s\S]*?\n        \}\n/,'').trimEnd(),
        betweenText(baseSchedule,fetchStart,'        const resDocs =').trimEnd());
    const full=source('js/booking-core.js');
    assert.match(full,/expiryConsentRequestId: requestId/);
    assert.match(full,/stagedTransfer\?\{transferQuoteWon:/);
    const core=full.split(String.fromCharCode(10))
        .filter(line=>!['...(uid === "TRANSFER"','? { expiryPolicySinceMs:', 'const expiryTerms = await loadTransferExpiryTerms','const expiryNotice =','...(stagedTransfer?{transferQuoteWon:', '...(Number.isSafeInteger(unitQuotes[slots.indexOf(slot)])?{unitQuoteWon:'].some(prefix=>line.trim().startsWith(prefix)))
        .join(String.fromCharCode(10))
        .replace('\\n가예약을 신청하시겠습니까?', '로 입금하시겠습니까?').replace('${expiryNotice}', '').replace('saveBook("TRANSFER", expiryTerms, expiryTerms === undefined)','saveBook("TRANSFER")'),base=original('js/booking-core.js');
    const between=(text,start,end)=>text.slice(text.indexOf(start),text.indexOf(end,text.indexOf(start)));
    const normalizeCenter=text=>text.replace(/\bbookingCenter\b/g,'currentCenter');
    assert.equal(normalizeCenter(between(core,'        await validateDailyReservationLimits(attemptMeta);','        await runBookingTransactionWithRetry(')),between(base,'        await validateDailyReservationLimits(attemptMeta);','        await db.runTransaction('));
    assert.equal(normalizeCenter(between(core,'            // 2단계: 충돌 체크','        await logBookingAttempt({ ...attemptMeta, result: \'SUCCESS\'')),between(base,'            // 2단계: 충돌 체크','        await logBookingAttempt({ ...attemptMeta, result: \'SUCCESS\''));
    // Payment provider request fields must remain identical. New venue/price guards
    // before and after payment are intentional and tested by payment-method-policy.
    const paymentPayload=text=>between(text,'        IMP.request_pay({','        }, function(rsp) {');
    assert.equal(paymentPayload(full),paymentPayload(base));
    assert.match(full,/if\(!unchanged\(\)\|\|!isCardPaymentEnabled\(\)\)/);
    assert.match(full,/if\(!unchanged\(\)\)return alert/);
});
test('refund percentages and legacy sharing methods stay unchanged with venue-aware price and contact routing',()=>{
    const current=source('js/my-reservations.js'),base=original('js/my-reservations.js');
    const segment=(text,start,end)=>{const a=text.indexOf(start),b=text.indexOf(end,a);assert.ok(a>=0&&b>a);return text.slice(a,b).split('\n').map(x=>x.trimEnd()).join('\n');};
    // Only the selected venue and recorded quote change. Refund time thresholds cannot change.
    assert.equal(segment(current,'    let rate = 0;','/* [수정] 나의 예약 목록'),segment(base,'    let rate = 0;','/* [수정] 나의 예약 목록'));
    assert.equal(segment(current,'function shareViaSMS(', 'async function getAdminPhoneNumber('),segment(base,'function shareViaSMS(', 'async function getAdminPhoneNumber('));
    assert.match(current,/getMatrixPriceBySlot\(resDateStr, resTime, isCitizen, center\)/);
    assert.match(current,/getAdminPhoneNumber\(targets\[0\]\?\.center\|\|'국제'\)/);
});
test('production Firebase connector never touches emulator, persistence or SDK auth methods',()=>{
    const c={APP_ENV:{isDevelopment:false}};c.window=c;vm.createContext(c);vm.runInContext(source('js/firebase-environment.js'),c);
    c.connectDevelopmentEmulators(new Proxy({},{get(){throw new Error('Production SDK must be untouched');}}));
    assert.equal(c.devLogin,undefined);
});
test('production Firebase options match baseline and only development options use demo project',()=>{
    function evaluate(s,dev){const c={APP_ENV:{isDevelopment:dev,firebaseConfig:{projectId:'demo-kjtennis-local'}}};c.window=c;vm.createContext(c);vm.runInContext(s,c);return JSON.parse(JSON.stringify(c.firebaseConfig));}
    assert.deepEqual(evaluate(source('js/config.js'),false),evaluate(original('js/config.js'),false));
    assert.equal(evaluate(source('js/config.js'),true).projectId,'demo-kjtennis-local');
});
test('repository runtime tools contain no sibling application paths',()=>{
    for(const file of ['dev/tools.mjs','dev/run-emulators.mjs','dev/browser-check.mjs'])assert.doesNotMatch(source(file),/kimhaemach|openmachsystem|\.\.\/\.\.\//);
});
