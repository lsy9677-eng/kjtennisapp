import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {MessageChannel} from 'node:worker_threads';
import {changeSettings,normalizeSettings,pendingGroup,planNotices,approvalTarget,noticeReservationTarget,cancellationSlot,expiryCancellation,adminProcessingEnabled,parseQuietHours,quietHoursFrom,isQuietAt,planCancellation,approvedSlot,planApproval} from '../push-server/core.mjs';
const at=Date.parse('2026-12-07T04:10:00Z');
const time=ms=>({toMillis:()=>ms});
const cfg={member:true,admin:true,memberNote:'입금 후 확인해 주세요.',adminNote:'예약 현황을 확인하세요.'};
const base={requestId:'req_test_1', uid:'user-one', name:'테스트 예약자', date:'2026-12-14', center:'국제',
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
test('inbox carries actual bank and valid deadline, but only admin push shows the booker’s name',()=>{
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
    assert.doesNotMatch(result[0].lockedScreenBody,/테스트 예약자/);
    assert.match(result[1].lockedScreenBody,/테스트 예약자/);
    assert.doesNotMatch(result[1].lockedScreenBody,/가상은행|000-00/);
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

test('admin approval target is tied to live original request and never reopens closed slots',()=>{
    const [member,staff]=planNotices(pendingGroup(rows,base,at+1000),changeSettings({},cfg,at-1),['staff'],null,null);
    assert.deepEqual(approvalTarget(rows,staff,at+1000).details.map(x=>x.id),rows.map(r=>r.id));
    assert.equal(approvalTarget(rows,member,at+1000),null);
    assert.equal(approvalTarget(rows.map(r=>({...r,d:{...r.d,status:'BOOKED'}})),staff,at+1000),null);
    assert.equal(approvalTarget(rows.map(r=>({...r,d:{...r.d,at:time(at+1)}})),staff,at+1000),null);
});
test('cancellation distinguishes confirmed, provisional and grouped expiry, not old cleanup',()=>{
    assert.equal(cancellationSlot(base,rows[0].id,at+1).status,'PENDING');
    const booked=cancellationSlot({...base,status:'BOOKED'},rows[0].id,at+1);
    assert.equal(booked.status,'BOOKED');
    assert.equal(cancellationSlot(base,rows[0].id,Date.parse('2026-12-30T00:00:00Z')),null);
    const exp=expiryCancellation({...base,canceledAt:time(at+1),reason:'UNCONFIRMED_BANK_TRANSFER_TIMEOUT',slots:[{court:2,time:19},{court:2,time:20}]});
    const result=planCancellation(exp,'expire',changeSettings({},cfg,at-1),['staff']);
    assert.equal(result.length,2);
    assert.match(result[1].title,/자동취소/);
    assert.match(result[1].body,/2코트 19시, 20시/);
    assert.doesNotMatch(result[0].body,/테스트 예약자/);
    assert.deepEqual(planCancellation(booked,'slot',changeSettings({},cfg,at+2),['staff']),[]);
});

test('old admin request notification opens the exact confirmed booking without reviving approval',()=>{
    const [,staff]=planNotices(pendingGroup(rows,base,at+1000),changeSettings({},cfg,at-1),['staff'],null,null);
    const confirmed=rows.map(({id,d})=>({id,d:{...d,status:'BOOKED',name:'변경된 표시 이름'}}));
    const past=Date.parse('2026-12-30T00:00:00Z');
    assert.equal(approvalTarget(confirmed,staff,at+1000),null);
    assert.equal(approvalTarget(rows,staff,past),null);
    assert.deepEqual(noticeReservationTarget(confirmed,staff),{name:'변경된 표시 이름',center:'국제',date:base.date,
        slots:[{court:2,time:19,status:'BOOKED'},{court:2,time:20,status:'BOOKED'}]});
    const reused=[{id:rows[0].id,d:{...confirmed[0].d,requestId:'another-request',at:time(at+2000)}}];
    assert.equal(noticeReservationTarget(reused,staff),null);
    assert.equal(noticeReservationTarget(confirmed,{...staff,ownerUid:'different'}),null);
    assert.equal(noticeReservationTarget(confirmed,{...staff,role:'member'}),null);
    assert.equal(noticeReservationTarget([{id:rows[0].id,d:{...confirmed[0].d,at:time(at+1)}}],staff),null);
    assert.equal(noticeReservationTarget([{id:rows[0].id,d:{...confirmed[0].d,status:'CANCELED'}}],staff),null);
    assert.deepEqual(noticeReservationTarget(rows.map(({id,d})=>({id,d:{...d,at:time(at+0.53)}})),staff).slots.map(s=>s.status),['PENDING','PENDING']);
});
test('processing notices default on per admin; opting out leaves new requests and member results intact',()=>{
    const settings=changeSettings({},cfg,at-1);
    const admins=[{id:'muted',profile:{adminProcessingNotices:false}},{id:'explicit',profile:{adminProcessingNotices:true}},{id:'default'}];
    const enabled=admins.filter(x=>adminProcessingEnabled(x.profile)).map(x=>x.id);
    assert.deepEqual(enabled,['explicit','default']);
    const canceled=cancellationSlot(base,rows[0].id,at+1);
    const expired=expiryCancellation({...base,canceledAt:time(at+1),reason:'UNCONFIRMED_BANK_TRANSFER_TIMEOUT',slots:[{court:2,time:19}]});
    for(const event of [canceled,expired]){
        assert.deepEqual(planCancellation(event,'key',settings,enabled).map(x=>x.uid),['user-one','explicit','default']);
        assert.deepEqual(planCancellation(event,'key',settings,[]).map(x=>x.uid),['user-one']);
        const off={...settings,admin:false};
        assert.deepEqual(planCancellation(event,'key',off,enabled).map(x=>x.uid),['user-one']);
    }
    const group=pendingGroup(rows,base,at+1000);
    assert.deepEqual(planNotices(group,settings,admins.map(x=>x.id),null,null).map(x=>x.uid),['user-one','muted','explicit','default']);
});

test('admin quiet hours are off by default, interpret KST, and allow overnight and daytime ranges',()=>{
    const utc=s=>Date.parse('2026-12-07T'+s+':00Z');
    assert.deepEqual(quietHoursFrom(),{enabled:false,start:'22:00',end:'07:00'});
    assert.equal(isQuietAt({},utc('13:00')),false);
    for(const bad of [
        {enabled:true,start:'22:00',end:'22:00'},
        {enabled:'true',start:'22:00',end:'07:00'},
        {enabled:true,start:'9:00',end:'07:00'},
        {enabled:true,start:'24:00',end:'07:00'},
    ]) assert.equal(parseQuietHours(bad),null);
    const overnight={adminQuietHours:{enabled:true,start:'22:00',end:'07:00'}};
    for(const clock of ['13:00','14:59','15:00','21:59'])assert.equal(isQuietAt(overnight,utc(clock)),true,clock);
    for(const clock of ['12:59','22:00','12:00'])assert.equal(isQuietAt(overnight,utc(clock)),false,clock);
    const daytime={adminQuietHours:{enabled:true,start:'09:00',end:'11:30'}};
    for(const clock of ['00:00','02:29'])assert.equal(isQuietAt(daytime,utc(clock)),true,clock);
    for(const clock of ['23:59','02:30'])assert.equal(isQuietAt(daytime,utc(clock)),false,clock);
});
test('approval identity matches browser timestamp even if server rounds milliseconds down',()=>{
    const [,staff]=planNotices(pendingGroup(rows,base,at+1000),changeSettings({},cfg,at-1),['staff'],null,null);
    const fractional=rows.map(r=>({...r,d:{...r.d,at:{toMillis:()=>at,seconds:Math.floor(at/1000),nanoseconds:123000}}}));
    assert.equal(JSON.parse(approvalTarget(fractional,staff,at+1000).details[0].approvalIdentity)[2],at+0.123);
});

test('only committed approval of the owner’s same transfer slot sends a member confirmation',()=>{
    const stamped={seconds:(at+5000)/1000,nanoseconds:321000,toMillis:()=>at+5000};
    const after={...base,status:'BOOKED',approvedAt:stamped};
    const current=approvedSlot(base,after,rows[0].id,at+5000);
    assert.ok(current);
    assert.match(current.stamp,/:321000$/);
    assert.equal(approvedSlot(base,{...after,uid:'other'},rows[0].id,at+5000),null);
    assert.equal(approvedSlot(base,{...after,paymentUid:'CARD'},rows[0].id,at+5000),null);
    assert.equal(approvedSlot(after,after,rows[0].id,at+5000),null);
    assert.equal(approvedSlot(base,after,'noncanonical',at+5000),null);
    assert.equal(planApproval(current,'commit',normalizeSettings({admin:true})),null);
    const notice=planApproval({...current,slots:[{court:2,time:19},{court:2,time:20}]},'commit',changeSettings({},cfg,at-1));
    assert.equal(notice.uid,base.uid);
    assert.equal(notice.role,'member');
    assert.equal(notice.kind,'approved');
    assert.match(notice.title,/예약 확정/);
    assert.match(notice.body,/2코트 19시, 20시/);
    assert.equal(planApproval(current,'commit',changeSettings({},cfg,at+6000)),null);
});

test('push click opens exact reservation in a warm or cold app and ignores unrelated notices',async()=>{
    const sw=readFileSync(new URL('../sw.js',import.meta.url),'utf8');
    const origin='https://tenniskj-app.pages.dev';
    const id='a'.repeat(64);
    let handler,existing=[],calls=[];
    const self={location:{origin},addEventListener(n,fn){if(n==='notificationclick')handler=fn;},
        clients:{matchAll:async()=>existing,openWindow:async url=>{calls.push(['open',url]);}}};
    runInNewContext(sw,{self,URL,MessageChannel,setTimeout,clearTimeout,importScripts(){}});
    async function click(data={},tag=''){
        let pending;let stop=false;
        handler({notification:{data,tag,close(){}},stopImmediatePropagation(){stop=true;},waitUntil(p){pending=p;}});
        await pending;return stop;
    }
    assert.equal(await click({FCM_MSG:{data:{bookingNoticeId:id}}}),true);
    assert.deepEqual(calls,[['open',origin+'/?notice='+id]]);
    calls=[];
    existing=[{url:origin+'/',focus:async()=>calls.push(['focus']),postMessage(m,[port]){
        calls.push(['route',m.id]);port.postMessage({accepted:true});port.close();}}];
    assert.equal(await click({},'booking-'+id),true);
    assert.deepEqual(calls,[['route',id],['focus']]);
    calls=[];
    assert.equal(await click({url:'https://example.net'},'other-notice'),false);
    assert.equal(calls.length,0);
});
