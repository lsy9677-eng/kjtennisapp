import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {changeSettings,normalizeSettings,pendingGroup,planNotices} from '../push-server/core.mjs';
const at=Date.parse('2026-12-07T04:10:00Z');
const time=ms=>({toMillis:()=>ms});
const cfg={member:true,admin:true,memberNote:'입금 후 확인해 주세요.',adminNote:'예약 현황을 확인하세요.'};
const base={requestId:'req_test_1', uid:'user-one', date:'2026-12-14', center:'국제',
    at:time(at), court:2, time:19, requestStartedAtMs:at-1000, requestSlotCount:2, status:'PENDING',
    actorRole:'USER', paymentUid:'TRANSFER', source:'WEB_APP_V10', expiryConsentRequestId:'req_test_1',
    expiryPolicySinceMs:at-3000, expiryMinutes:120};
const slot=d=>({id:[d.center,d.date,d.court,d.time].join('_'),d});
const rows=[slot(base),slot({...base,time:20})];
test('default off; each audience can be turned off; old reservations are not queued',()=>{
    const group=pendingGroup(rows,base,at+1000);
    assert.ok(group);
    assert.deepEqual(planNotices(group,normalizeSettings(),['staff'],null,null),[]);
    assert.deepEqual(planNotices(group,changeSettings({},cfg,at+1),['staff'],null,null),[]);
    const settings=changeSettings({},cfg,at-1);
    const onlyAdmin=changeSettings(settings,{...cfg,member:false},at+30);
    assert.deepEqual(planNotices(group,onlyAdmin,['staff'],null,null).map(x=>x.role),['admin']);
    const reenabled=changeSettings(onlyAdmin,cfg,at+100);
    assert.equal(reenabled.memberSince,at+100);
    assert.equal(reenabled.adminSince,at-1);
});
test('one committed transfer per audience; excludes partial, approved, changed slot, card and older events',()=>{
    assert.ok(pendingGroup(rows,base,at+1000));
    assert.equal(pendingGroup(rows.slice(0,1),base,at+1000),null);
    assert.equal(pendingGroup([rows[0],slot({...base,time:20,uid:'wrong'})],base,at+1000),null);
    assert.equal(pendingGroup([rows[0],slot({...base,time:20,status:'BOOKED'})],base,at+1000),null);
    assert.equal(pendingGroup(rows,{...base,paymentUid:'CARD'},at+1000),null);
    assert.equal(pendingGroup(rows,base,at+1_800_001),null);
});
test('inbox carries actual bank and valid deadline, but lock screen has neither bank nor member identity',()=>{
    const group=pendingGroup(rows,base,at+1000);
    const settings=changeSettings({},cfg,at-1);
    const expiry={enabled:true,activeSince:time(at-3000),minutes:120};
    const result=planNotices(group,settings,['staff','staff','user-one'],{bankName:'가상은행',bankAccount:'000-00-000'},expiry);
    assert.deepEqual(result.map(x=>x.uid),['user-one','staff']);
    assert.equal(result[0].bank,'가상은행 000-00-000');
    assert.equal(result[1].bank,'');
    assert.equal(result[0].deadline,at+7_200_000);
    assert.match(result[0].body,/15:10/);
    assert.match(result[0].body,/2코트 19시, 20시/);
    assert.match(result[0].body,/입금 후 확인해 주세요/);
    assert.doesNotMatch(result[0].lockedScreenBody,/가상은행|000-00|user-one/);
    const repeat=planNotices(group,settings,['staff'],{}, {...expiry,enabled:false});
    assert.equal(repeat[0].id,result[0].id);
    assert.equal(repeat[0].deadline,null);
});
test('manual SMS path remains independent; staged functions do not invoke Aligo',()=>{
    const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
    assert.match(read('js/booking-core.js'),/sendSmsToAdmin\(bkName, bkPhone, date, courtTimeStr, payMethod, amt\)/);
    assert.doesNotMatch(read('push-server/index.mjs'),/aligo\.in|sendSmsToAdmin|sendSMS\(/i);
    assert.match(read('js/booking-push.js'),/Notification\.requestPermission\(/);
    assert.match(read('index.html'),/id="bookingPushMember"/);
    assert.match(read('index.html'),/id="bookingPushStaff"/);
});
