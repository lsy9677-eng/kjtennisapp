/*
 * STEP 10 - Admin Actions Module
 * 관리자 예약/승인/취소/일괄처리 주변 저장 로직을 dev/index.dev.html에서 분리했습니다.
 * 주의: saveBook(), doPay(), loadDB() 핵심 예약/결제 함수는 아직 index.dev.html에 남겨 안정성을 유지합니다.
 */
let venueAdminBusy = false;

function renderBulkVenueCourts() {
    const venue = document.getElementById('bulkVenue')?.value;
    const box = document.getElementById('bulkCourts'), note = document.getElementById('bulkVenueNote');
    if (!box) return;
    const valid = isAdmin && canManageVenue(venue) && !!CENTERS[venue];
    box.replaceChildren();
    if (valid) for (let court=1; court<=CENTERS[venue].courts;court++) {
        const label=document.createElement('label');
        label.style.fontSize='0.8rem';
        const input=document.createElement('input');
        input.type='checkbox'; input.value=String(court);input.className='chk-bulk-court';input.disabled=venueAdminBusy;
        input.setAttribute('aria-label', CENTERS[venue].name+' '+court+'코트');
        label.append(input,document.createTextNode(' '+court+'코트'));
        box.appendChild(label);
    }
    if(note)note.textContent=valid ? CENTERS[venue].name+' · '+CENTERS[venue].courts+'면 · 이 구장에만 적용' : '관리 가능한 구장을 선택하세요.';
}

function renderVenueAdminTools(resetFromHeader=false) {
    const ids = isAdmin ? getManagedVenueIds() : [];
    const scopeNote=document.getElementById('adminVenueScopeNote');
    if(scopeNote)scopeNote.textContent=ids.length?'관리 권한: '+ids.join(' · '):'관리 권한이 확인되지 않았습니다. 개발자에게 구장 배정을 확인해 주세요.';
    const preferred = ids.includes(currentCenter) ? currentCenter : (ids[0]||'');
    const bulk=document.getElementById('bulkVenue');
    const prior=bulk?.value;
    for(const selectId of ['bulkVenue','rangeDeleteVenue']){
        const control=document.getElementById(selectId);
        if(!control)continue;
        const previous=control.value;
        control.replaceChildren(...ids.map(id=>{
            const option=document.createElement('option');option.value=id;
            option.textContent=CENTERS[id].name+' ('+CENTERS[id].courts+'면)'+(!isPublicCenter(id)?' · 비공개':'');
            return option;
        }));
        const next=!resetFromHeader||venueAdminBusy ? previous : preferred;
        control.value=ids.includes(next)?next:preferred;
        control.disabled=venueAdminBusy||ids.length===0;
    }
    if(resetFromHeader&&!venueAdminBusy){
        const special=document.getElementById('rangeDeleteIncludeSpecial');if(special)special.checked=false;
    }
    if(bulk&&(prior!==bulk.value||resetFromHeader||!document.querySelector('#bulkCourts .chk-bulk-court')))renderBulkVenueCourts();
    for(const id of ['btnVenueBulkReserve','btnVenueRangeDelete']){
        const button=document.getElementById(id);if(button)button.disabled=venueAdminBusy||ids.length===0;
    }
    for(const id of ['btnGlobalBackup','btnGlobalRestore']){
        const button=document.getElementById(id);
        if(button){const allowed=isAdmin&&canManageSharedAdministration();button.style.display=allowed?'':'none';button.disabled=!allowed;}
    }
}

function setVenueAdminBusy(busy) {
    venueAdminBusy=busy;
    for(const id of ['bulkVenue','rangeDeleteVenue','btnVenueBulkReserve','btnVenueRangeDelete','rangeDeleteIncludeSpecial']){
        const el=document.getElementById(id);if(el)el.disabled=busy;
    }
    for(const el of document.querySelectorAll('#bulkCourts .chk-bulk-court'))el.disabled=busy;
    if(!busy)renderVenueAdminTools(false);
}

function assertVenueOperationActor(actor,venue) {
    if(!isAdmin||!actor||auth.currentUser?.uid!==actor||!canManageVenue(venue)||!Object.prototype.hasOwnProperty.call(CENTERS,venue))
        throw Error((venue||'선택한 구장')+'의 관리 권한이 확인되지 않았습니다. 로그인 계정과 개발자의 담당 구장 배정을 확인해 주세요.');
}

function venueOperationDates(start,end) {
    const parse=value=>{
        if(!/^\d{4}-\d{2}-\d{2}$/.test(value))throw Error('시작일과 종료일을 선택해 주세요.');
        const time=Date.parse(value+'T00:00:00Z');
        if(!Number.isFinite(time)||new Date(time).toISOString().slice(0,10)!==value)throw Error('올바른 날짜를 입력해 주세요.');
        return time;
    };
    const s=parse(start),e=parse(end);
    if(s>e)throw Error('종료일은 시작일보다 빠를 수 없습니다.');
    const days=(e-s)/86400000+1;
    if(days>366)throw Error('한 번에 최대 366일까지 처리할 수 있습니다.');
    return Array.from({length:days},(_,i)=>new Date(s+i*86400000).toISOString().slice(0,10));
}

function buildVenueBulkTargets({venue,start,end,courts,timeS,timeE,label,customPrice}) {
    const dates=venueOperationDates(start,end);
    if(!Object.prototype.hasOwnProperty.call(CENTERS,venue))throw Error('대상 구장을 선택해 주세요.');
    if(!label||label.length>80)throw Error('대관 명칭을 80자 이내로 입력해 주세요.');
    if(!courts.length||new Set(courts).size!==courts.length||courts.some(c=>!Number.isInteger(c)||c<1||c>CENTERS[venue].courts))
        throw Error('선택한 구장의 코트를 확인해 주세요.');
    if(!Number.isInteger(timeS)||!Number.isInteger(timeE)||timeS<6||timeE>22||timeS>=timeE)throw Error('시간 범위는 06시~22시 사이로 설정해 주세요.');
    if(customPrice!==null&&(!Number.isSafeInteger(customPrice)||customPrice<0||customPrice>10000000))throw Error('시간당 요금을 0~10,000,000원 사이의 정수로 입력해 주세요.');
    const total=dates.length*courts.length*(timeE-timeS);
    if(total>5000)throw Error('한 번에 최대 5,000시간 대관 가능합니다. 기간을 나누어 실행해 주세요.');
    return dates.map(date=>({date,slots:courts.flatMap(court=>Array.from({length:timeE-timeS},(_,i)=>{
        const time=timeS+i;return {center:venue,date,court,time,id:buildSlotLockId(venue,date,court,time)};
    }))}));
}

function assertBulkNoConflict(targets,reservations,recurring) {
    const occupied=new Set(reservations.map(x=>buildSlotLockId(x.center,x.date,Number(x.court),Number(x.time))));
    for(const day of targets)for(const slot of day.slots){
        if(occupied.has(slot.id)||recurring.some(rule=>rule.center===slot.center&&Number(rule.court)===slot.court&&Number(rule.time)===slot.time&&recurringRuleMatchesDate(rule,slot.date)))
            throw Error(slot.date+' '+slot.court+'코트 '+slot.time+'시에 기존 예약 또는 정기대관이 있습니다. 겹치는 시간은 덮어쓰지 않습니다.');
    }
}

async function loadVenueRangeReservations(venue,start,end) {
    return db.collection('reservations').where('center','==',venue).where('date','>=',start).where('date','<=',end).get({source:'server'});
}

async function doBulkReserve() {
    if(venueAdminBusy)return;
    const venue=document.getElementById('bulkVenue')?.value;
    const actor=auth.currentUser?.uid;
    let done=0,started=false;
    try{
        assertVenueOperationActor(actor,venue);
        const start=document.getElementById('bulkStart').value,end=document.getElementById('bulkEnd').value;
        const timeS=Number(document.getElementById('bulkTimeStart').value),timeE=Number(document.getElementById('bulkTimeEnd').value);
        const label=document.getElementById('bulkLabel').value.trim();
        const courts=Array.from(document.querySelectorAll('#bulkCourts .chk-bulk-court:checked'),el=>Number(el.value));
        const priceValue=document.getElementById('bulkUnitPrice').value.trim(),customPrice=priceValue===''?null:Number(priceValue);
        const targets=buildVenueBulkTargets({venue,start,end,courts,timeS,timeE,label,customPrice});
        const total=targets.reduce((n,day)=>n+day.slots.length,0);
        setVenueAdminBusy(true);started=true;
        const [reservations,recurring]=await Promise.all([loadVenueRangeReservations(venue,start,end),db.collection('recurring').where('center','==',venue).get({source:'server'})]);
        assertVenueOperationActor(actor,venue);
        assertBulkNoConflict(targets,reservations.docs.map(d=>d.data()),recurring.docs.map(d=>d.data()));
        if(!confirm(CENTERS[venue].name+' 단체 대관\n'+start+' ~ '+end+'\n코트: '+courts.join(', ')+'번 / '+timeS+'~'+timeE+'시\n총 '+total+'시간 · '+label+'\n해당 구장만 예약하며 기존 예약은 덮어쓰지 않습니다. 진행할까요?'))return;
        const phone=getVenuePolicy(venue).adminPhone||'';
        for(const day of targets){
            assertVenueOperationActor(actor,venue);
            // Recheck recurring and any non-canonical legacy reservations just before the date is committed.
            const [latest,latestRecurring]=await Promise.all([loadVenueRangeReservations(venue,day.date,day.date),db.collection('recurring').where('center','==',venue).get({source:'server'})]);
            assertVenueOperationActor(actor,venue);
            assertBulkNoConflict([day],latest.docs.map(d=>d.data()),latestRecurring.docs.map(d=>d.data()));
            done+=await db.runTransaction(async tx=>{
                assertVenueOperationActor(actor,venue);
                const refs=day.slots.map(s=>db.collection('reservations').doc(s.id));
                const lockRefs=slotLocksEnabled?day.slots.map(s=>db.collection('slot_locks').doc(s.id)):[];
                const snapshots=await Promise.all([...refs,...lockRefs].map(ref=>tx.get(ref)));
                if(snapshots.some(d=>d.exists))throw Error(day.date+' 예약이 이미 등록되었거나 변경되었습니다. 중복을 방지하기 위해 중단합니다.');
                assertVenueOperationActor(actor,venue);
                day.slots.forEach((s,i)=>{
                    const data={center:venue,date:s.date,court:s.court,time:s.time,name:label,phone,status:'BOOKED',uid:'ADMIN_BULK',at:new Date()};
                    if(customPrice!==null)data.customPrice=customPrice;
                    tx.set(refs[i],data);
                    if(slotLocksEnabled)tx.set(lockRefs[i],{reservationId:s.id,center:venue,date:s.date,court:s.court,time:s.time,status:'BOOKED',name:label,phone,createdAt:new Date()});
                });
                return day.slots.length;
            });
            refreshAfterCourtMutation(venue,day.date);
        }
        alert(CENTERS[venue].name+' 단체 대관 '+done+'시간 완료!');
        closeModal('modalSet');
    }catch(err){const detail=/permission-denied$/.test(String(err?.code||''))?(venue||'선택한 구장')+' 단체 대관 서버 권한 확인 실패. 로그인 계정 및 담당 구장 배정을 확인해 주세요.':err.message;alert('단체 대관 '+(done?'일부 완료 ('+done+'시간). 나머지는 중단: ':'중단: ')+detail);}
    finally{if(started)setVenueAdminBusy(false);}
}

function reservationApprovalIdentity(d) {
    const at = d.at || d.createdAt || d.pendingAt;
    const stamp = typeof at?.toMillis === 'function' ? at.toMillis() :
        Number.isFinite(at?.seconds) ? at.seconds * 1000 + (at.nanoseconds || 0) / 1000000 :
        at instanceof Date ? at.getTime() : (at || null);
    return JSON.stringify([d.requestId || null, d.uid || null, stamp, d.name || '', d.phone || '', d.center || '', d.date || '', d.court, d.time]);
}
// Store the grouping alongside the deletions, so the server never has to guess
// which hours belonged to the same click or wait for other Firestore events.
async function writeCancellationGroup(writer,docs){
    const rows=docs.flatMap(doc=>{
        const d=doc.data();
        return d&&['국제','능동','동부','원도심'].includes(d.center)&&['BOOKED','PENDING'].includes(d.status)&&
            typeof d.uid==='string'&&d.uid&&d.uid!=='guest'&&
            doc.id===[d.center,d.date,d.court,d.time].join('_')?[{id:doc.id,d}]:[];
    });
    if(rows.length<2)return;
    const store=db.collection('recovery_points'), group=store.doc();
    const noticeMarkerAt=firebase.firestore.FieldValue.serverTimestamp();
    const slots=await Promise.all(rows.map(async ({id,d})=>{
        const at=d.at;
        const stamp=Number.isInteger(at?.seconds)?at.seconds+':'+at.nanoseconds:(at?.toMillis?.()||'');
        const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify([id,d.uid,d.requestId||'',stamp])));
        const key=Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
        return {key,id,center:d.center,uid:d.uid,name:typeof d.name==='string'?d.name.slice(0,60):'',date:d.date,
            court:d.court,time:d.time,status:d.status};
    }));
    const actorUid=auth.currentUser.uid;
    writer.set(group,{noticeMarkerAt,slots,actorUid});
    for(const {key} of slots)writer.set(store.doc('notice_cancel_'+key),{noticeMarkerAt,group:group.id,actorUid});
}
let pendingGroupIdentities = new Map();
async function approveUnchangedPending(entries) {
    if (!isAdmin || !entries.length || entries.length > 400) throw new Error('승인 대상이 올바르지 않습니다.');
    const items = await db.runTransaction(async t => {
        const docs = await Promise.all(entries.map(e => t.get(db.collection('reservations').doc(e.id))));
        const items = docs.map((doc,i) => {
            const d = doc.data();
            if (!d || d.status !== 'PENDING' || reservationApprovalIdentity(d) !== entries[i].identity) {
                throw new Error('예약이 취소되었거나 변경되었습니다. 새로고침 후 다시 확인하세요.');
            }
            return d;
        });
        docs.forEach((doc,i) => t.update(doc.ref,{status:'BOOKED', approvedAt:firebase.firestore.FieldValue.serverTimestamp(),
            ...(items[i].expiryConsentRequestId ? { approvalRequestId:items[i].requestId } : {})}));
        return items;
    });
    for (const d of items) refreshAfterCourtMutation(d.center,d.date);
    return items;
}

function openGroupApprove(jsonStr) {
    const data = JSON.parse(decodeURIComponent(jsonStr));
    const details = data.details;
    pendingGroupIdentities = new Map(details.map(d => [d.id,d.approvalIdentity]));
    
    // 데이터 저장 (문자 발송용)
    currentApproveData = {
        name: data.name,
        phone: data.phone,
        date: data.date,
        center: ['국제','능동','동부','원도심'].includes(data.center)?data.center:currentCenter
    };

    const listContainer = document.getElementById('groupDetailList');
    listContainer.innerHTML = "";
    
    // 모달 제목 설정 (초록색)
    const modalTitle = document.querySelector('#modalGroupDetail .modal-head');
    modalTitle.innerText = data.name
        ? "✅ 가승인 건 승인 처리 · "+(data.center||currentCenter)+" · "+data.name+" · "+data.date
        : "✅ 가승인 건 승인 처리";
    modalTitle.style.color = "#059669";

    // [핵심] 버튼을 '승인 모드'로 변경
    const actionBtn = document.getElementById('btnGroupAction');
    actionBtn.innerText = "선택한 항목 승인하기";
    actionBtn.className = "btn-full"; 
    actionBtn.style.background = "#10b981"; // 초록색 배경
    actionBtn.onclick = doGroupApprove; // 승인 함수 연결

    // 리스트 그리기 (체크박스 미리 모두 선택됨)
    details.sort((a,b) => a.time - b.time);
    details.forEach(item => {
        const div = document.createElement('div');
        div.style.padding = "10px";
        div.style.borderBottom = "1px solid #f1f5f9";
        div.style.display = "flex";
        div.style.alignItems = "center";
        
        div.innerHTML = `
            <label style="display:flex; align-items:center; width:100%; cursor:pointer;">
                <input type="checkbox" class="chk-part-del" value="${item.id}" data-time="${item.time}" data-court="${item.court}" checked 
                       style="width:20px; height:20px; margin-right:12px; accent-color:#10b981;">
                <span style="font-weight:700; color:#333; margin-right:8px;">${item.court}코트</span>
                <span style="color:#64748b;">${item.time}:00 ~ ${item.time+1}:00</span>
            </label>
        `;
        listContainer.appendChild(div);
    });

    openModal('modalGroupDetail');
}

async function doGroupApprove() {
    const checked = document.querySelectorAll('.chk-part-del:checked');
    if(checked.length === 0) return alert("승인할 항목을 선택하세요.");
    
    if(!confirm(`선택한 ${checked.length}건을 최종 승인하시겠습니까?`)) return;

    const entries=Array.from(checked,el=>({id:el.value,identity:pendingGroupIdentities.get(el.value)}));
    const approvalContact=currentApproveData;
    try {
        const items=await approveUnchangedPending(entries);
        const approvedTimes = items.map(d=>d.time);
        const approvedSlots = items.map(d=>({court:d.court,time:d.time}));
        alert("승인 처리되었습니다.");
        closeModal('modalGroupDetail');
        
        // 목록 새로고침
        if(document.getElementById('btnListAll').classList.contains('bg-blue')) loadAllRes('all');
        else loadAllRes('general');

        // Approval already runs its normal automatic notification workflow.
        // The separate composer lets the operator choose an additional notice or SMS.
        if(approvalContact){
            const d=approvalContact;
            const centerName=CENTERS[d.center].name;
            approvedSlots.sort((a,b)=>a.time-b.time||a.court-b.court);
            const timeStr=formatCourtTimeSummary(approvedSlots)||
                (approvedTimes.length===1?approvedTimes[0]+'시':approvedTimes[0]+'시 등 총 '+approvedTimes.length+'건');
            const smsMessage=['['+centerName+']',d.name+'님, 입금 확인되었습니다.','예약이 최종 확정되었습니다.','일시: '+d.date,'시간: '+timeStr].join('\n');
            openBookingApprovalContact(entries[0]?.id,d.phone,smsMessage);
        }

    } catch(err) {
        alert("승인 실패: " + err.message);
    }
}

function venueRangeDeleteStamp(data) {
    return JSON.stringify(data,(_,value)=>value&&typeof value==='object'&&!Array.isArray(value)?Object.fromEntries(Object.keys(value).sort().map(k=>[k,value[k]])):value);
}

function isVenueRangeDeleteCandidate(data,scope) {
    if(!data||data.center!==scope.venue||typeof data.date!=='string'||data.date<scope.start||data.date>scope.end)return false;
    const standard=['PENDING','BOOKED'].includes(data.status)&&data.uid!=='ADMIN_BULK';
    return standard||(scope.includeSpecial===true&&(data.status==='BLOCKED'||(data.status==='BOOKED'&&data.uid==='ADMIN_BULK')));
}

function assertVenueRangeDeleteSnapshot(scope,doc) {
    assertVenueOperationActor(scope.actor,scope.venue);
    const data=doc.exists?doc.data():null;
    if(!isVenueRangeDeleteCandidate(data,scope)||!scope.expected.has(doc.id)||scope.expected.get(doc.id)!==venueRangeDeleteStamp(data))
        throw Error('삭제 대상이 변경되었거나 선택 구장·기간에 해당하지 않습니다. 다시 조회해 주세요.');
}

async function doRangeDelete() {
    if(venueAdminBusy)return;
    const venue=document.getElementById('rangeDeleteVenue')?.value,actor=auth.currentUser?.uid;
    const start=document.getElementById('rangeDelStart').value,end=document.getElementById('rangeDelEnd').value;
    const scope={venue,actor,start,end,includeSpecial:document.getElementById('rangeDeleteIncludeSpecial')?.checked===true,expected:new Map(),deletedCount:0};
    let started=false;
    try{
        assertVenueOperationActor(actor,venue);venueOperationDates(start,end);
        setVenueAdminBusy(true);started=true;
        const snap=await loadVenueRangeReservations(venue,start,end);
        assertVenueOperationActor(actor,venue);
        const eligible=snap.docs.filter(doc=>isVenueRangeDeleteCandidate(doc.data(),scope));
        if(!eligible.length)return alert(CENTERS[venue].name+'에 삭제 대상 예약이 없습니다.');
        for(const doc of eligible)scope.expected.set(doc.id,venueRangeDeleteStamp(doc.data()));
        const kinds=scope.includeSpecial?'일반 예약 + 단체대관 + 예약불가':'일반 예약만';
        if(!confirm('⚠️ '+CENTERS[venue].name+' 기간별 예약 삭제\n'+start+' ~ '+end+'\n'+kinds+' '+eligible.length+'건\n정기예약, 다른 구장은 유지됩니다. 삭제 전 복구점을 저장합니다. 진행할까요?'))return;
        assertVenueOperationActor(actor,venue);
        window.__RECOVERY_LABEL__=CENTERS[venue].name+' 기간 일괄삭제 '+start+'~'+end+' ('+eligible.length+'건) 실행 전';
        let count;
        try{count=await deleteReservationsWithLocksByIds(eligible.map(doc=>doc.id),scope);}
        finally{window.__RECOVERY_LABEL__='';}
        alert(CENTERS[venue].name+' '+count+'건 삭제 완료!');
        closeModal('modalSet');
    }catch(err){const detail=/permission-denied$/.test(String(err?.code||''))?(venue||'선택한 구장')+' 기간별 삭제 서버 권한 확인 실패. 로그인 계정 및 담당 구장 배정을 확인해 주세요.':err.message;alert('기간별 삭제 '+(scope.deletedCount?'일부 완료 ('+scope.deletedCount+'건). 나머지는 중단: ':'중단: ')+detail);}
    finally{if(started)setVenueAdminBusy(false);}
}

async function doBlock(isRecur) {
    // [2026-09-22 hotfix] async 회원조회 전에 클릭 버튼을 먼저 보관합니다.
    // await 이후 브라우저의 전역 event가 사라져 예약이 중단되는 문제 방지.
    const actionBtn = (typeof event !== 'undefined' && event && event.target)
        ? event.target
        : document.activeElement;
    const date = document.getElementById('hiddenDate').value;
    const batch = db.batch();
    
    let inputName = document.getElementById('bkName').value.trim();
    if(!inputName) inputName = "정기";

    let inputPhone = document.getElementById('bkPhone').value.trim();
    // [2026-09-22 편의개선] 관리자 예약은 전화번호가 없어도 이름만으로 등록 가능


    // [2026-09-22] 관리자 대리예약: 이름+전화번호가 기존 회원과 정확히 일치하면 회원 UID 연결
    // 기존 회원이 아니어도 예약은 정상 생성되며, 회원 가입 후에는 내 예약의 이름+전화번호 보조매칭으로 표시됩니다.
    let matchedMemberUid = (document.getElementById('bkName')?.dataset.memberUid || '').trim();
    try {
        const normPhone = v => String(v || '').replace(/[^0-9]/g, '');
        const normName = v => String(v || '').trim().replace(/\s+/g, ' ');
        const digits = normPhone(inputPhone);
        const variants = [...new Set([inputPhone, digits,
            digits.length === 11 ? `${digits.slice(0,3)}-${digits.slice(3,7)}-${digits.slice(7)}` : '',
            digits.length === 10 ? `${digits.slice(0,3)}-${digits.slice(3,6)}-${digits.slice(6)}` : ''
        ].filter(Boolean))];
        if (!matchedMemberUid) for (const ph of variants) {
            const us = await db.collection('users').where('phone', '==', ph).limit(10).get();
            const hit = us.docs.find(doc => {
                const u = doc.data() || {};
                return normName(u.name) === normName(inputName) && normPhone(u.phone) === digits;
            });
            if (hit) { matchedMemberUid = hit.id; break; }
        }
    } catch (e) {
        console.warn('대리예약 회원 UID 연결 확인 실패(예약은 계속 진행):', e);
    }

    let targetDays = [];
    let rStart = "";
    let rEnd = "";
    let excludeHoliday = false;
    let monthlyFee = null; // [변경] 월 정액 요금 변수

    if(isRecur) {
        document.querySelectorAll('.chk-recur-day:checked').forEach(el => targetDays.push(parseInt(el.value)));
        if(targetDays.length === 0) return alert("최소 하나의 요일을 선택해야 합니다.");

        rStart = document.getElementById('recurStart').value;
        rEnd = document.getElementById('recurEnd').value;
        excludeHoliday = document.getElementById('chkRecurHoliday').checked; 
        
        // [변경] 월 이용료 가져오기 (recurMonthlyFee)
        const feeInput = document.getElementById('recurMonthlyFee').value;
        if(feeInput) monthlyFee = parseInt(feeInput);

        if(!rStart || !rEnd) return alert("시작일과 종료일을 모두 설정해주세요.");
        if(rStart > rEnd) return alert("종료일이 시작일보다 빠를 수 없습니다.");
    }

    const btn = actionBtn;
    const originTxt = (btn && typeof btn.innerText === 'string') ? btn.innerText : (isRecur ? '정기예약' : '예약하기');
    if (btn) {
        btn.innerText = "처리 중...";
        btn.disabled = true;
    }

    // (중복 검사 로직 생략 - 기존과 동일하게 진행한다고 가정하고 바로 저장으로 넘어갑니다)
    // 실제 코드 적용 시엔 기존의 중복 검사 로직(checkOverlap 호출 부분)을 그대로 두셔도 됩니다.

    selected.forEach(s => {
        if(isRecur) {
            const docData = { 
                center: currentCenter, 
                dayType: "mixed", 
                court: s.c, time: s.t, 
                name: inputName, phone: inputPhone, 
                status: "FIXED", 
                weekDays: targetDays,
                startDate: rStart, endDate: rEnd,
                excludeHoliday: excludeHoliday
            };
            
            // [핵심] 월 이용료가 있으면 저장
            if(monthlyFee !== null) docData.monthlyFee = monthlyFee;

            batch.set(db.collection("recurring").doc(), docData);
        } else {
            // 일반 1회성 예약
            const ref = db.collection('reservations').doc(buildSlotLockId(currentCenter, date, s.c, s.t));
            batch.set(ref, { 
                center: currentCenter, 
                date: date, court: s.c, time: s.t, 
                name: inputName, phone: inputPhone, 
                status: 'BOOKED', uid: matchedMemberUid || 'ADMIN', ownerId: matchedMemberUid || null, at: new Date() 
            });
            if(slotLocksEnabled) {
                batch.set(db.collection('slot_locks').doc(buildSlotLockId(currentCenter, date, s.c, s.t)), {
                    reservationId: ref.id,
                    center: currentCenter,
                    date,
                    court: s.c,
                    time: s.t,
                    status: 'BOOKED',
                    name: inputName,
                    phone: inputPhone,
                    createdAt: new Date()
                });
            }
        }
    });

    batch.commit().then(() => { 
        window.__adminAdditionalBookingPreset = null;
        alert(isRecur ? "정기 예약(월 계약)이 설정되었습니다." : "예약 완료"); 
        closeModal('modalBook'); 
        refreshAfterCourtMutation(currentCenter,date,{recurring:isRecur});
    }).catch(err => alert("오류: " + err.message))
    .finally(() => {
        if (btn) {
            btn.innerText = originTxt;
            btn.disabled = false;
        }
    });
}

function doBlockSlot() {
    if (selected.length === 0) return alert("막을 시간을 선택해주세요.");
    if (!confirm(`선택한 ${selected.length}개의 타임을 '예약 불가' 처리하시겠습니까?\n(회원들이 예약할 수 없게 됩니다)`)) return;

    const batch = db.batch();
    const date = document.getElementById('hiddenDate').value;
    
    // 막는 사유 (기본값: 시설점검) -> 필요하면 prompt로 입력받게 수정 가능
    // const reason = prompt("사유를 입력하세요", "시설점검");
    const reason = "⛔ 예약불가"; 

    selected.forEach(s => {
        const ref = db.collection('reservations').doc(buildSlotLockId(currentCenter, date, s.c, s.t));
        batch.set(ref, {
            center: currentCenter,
            date: date, 
            court: s.c, 
            time: s.t,
            name: reason,
            phone: 'ADMIN',
            status: 'BLOCKED',
            uid: 'ADMIN_BLOCK', 
            at: new Date()
        });
        if(slotLocksEnabled) {
            batch.set(db.collection('slot_locks').doc(buildSlotLockId(currentCenter, date, s.c, s.t)), {
                reservationId: ref.id,
                center: currentCenter,
                date,
                court: s.c,
                time: s.t,
                status: 'BLOCKED',
                name: reason,
                phone: 'ADMIN',
                createdAt: new Date()
            });
        }
    });

    batch.commit().then(() => {
        alert("처리가 완료되었습니다.");
        closeModal('modalBook');
        _invalidateReservationsCache(currentCenter, date); // 예약 완료 → 캐시 무효화
        _invalidateMyReservedDatesCache(currentCenter, bkPhone);
        scheduleLoadDB(0);
        drawCalendar();
        refreshTodayMyReservationCard(true);
    }).catch(err => alert("오류: " + err.message));
}

function openCancel(el) {
    const name = el.dataset.info;
    const phone = el.dataset.ph;
    const status = el.dataset.status;
    const date = document.getElementById('hiddenDate').value;
    const time = parseInt(el.dataset.t);
    const id = el.dataset.id;
    const coll = el.dataset.coll; 
    
    document.getElementById('dtInfo').value = name;
    document.getElementById('dtContact').value = phone;
    document.getElementById('dtInfo').dataset.memberUid = (el.dataset.uid || el.dataset.ownerId || '');
    
    window.cancelTarget = { 
        id: id, coll: coll, name: name, phone: phone, date: date, time: time, court: parseInt(el.dataset.c), status: status, approvalIdentity: el.dataset.approvalIdentity, memberStamp:el.dataset.memberStamp
    };
    
    const btnApproveGroup = document.getElementById('adminApproveBtns');
    const btnEdit = document.getElementById('btnEditBook');
    const cancelGroup = document.getElementById('cancelBtnGroup'); 

    btnEdit.style.display = 'none';
    btnApproveGroup.style.display = 'none';
    cancelGroup.style.display = 'none';

    const canSelect=!isAdmin&&memberCancelableCell(el);
    const showAdminList=isAdmin&&coll==='reservations'&&['PENDING','BOOKED','FIXED'].includes(status);
    window.cancelTarget.checklistActive=showAdminList;
    window.cancelTarget.recurringCompact=isAdmin&&coll==='recurring';
    document.getElementById('btnEditBook').textContent='수정 저장';
    document.getElementById('modalCancel').classList.toggle('member-cancel-layout',!isAdmin);
    const slotStatus={PENDING:'입금 대기',BOOKED:'예약 확정',FIXED:'정기 예약'};
    document.getElementById('memberCancelSummary').textContent=isAdmin?'':canSelect?date+' 내 예약':[
        date, window.cancelTarget.court+'코트', time+':00~'+(time+1)+':00',slotStatus[status]
    ].filter(Boolean).join(' · ');

    if(isAdmin) {
        // === 관리자 모드 (기존 동일) ===
        document.getElementById('dtInfo').readOnly = false;
        document.getElementById('dtContact').readOnly = false;
        document.getElementById('dtInfo').style.background = "#fff";
        document.getElementById('dtContact').style.background = "#fff";
        if (typeof window.prepareAdminReservationMemberTools === 'function') {
            window.prepareAdminReservationMemberTools('edit');
        }
        
        btnEdit.style.display = 'block';
        cancelGroup.style.display = 'flex'; 
        cancelGroup.style.flexDirection = 'column'; 
        cancelGroup.style.gap = '8px';

        let btnColorTime = "#f87171"; 
        let btnColorDay = "#b91c1c";
        let btnTxtTime = "이 예약 1건만 취소";
        let btnTxtDay = "오늘 예약 모두 취소";
        
        if(status === 'PENDING') {
            btnColorTime = "#64748b"; 
            btnColorDay = "#334155";
            btnTxtTime = "🚫 승인 거절 (삭제)";
            btnTxtDay = "🚫 오늘 신청 모두 거절";
        }

        if(coll === 'recurring') {
            const hour=h=>String(h).padStart(2,'0')+':00';
            document.getElementById('recurringAdminWhen').textContent=date+' · '+el.dataset.c+'코트 · '+hour(time)+'~'+hour(time+1);
            document.getElementById('recurringAdminBooker').textContent=name||'예약자 정보 없음';
            cancelGroup.innerHTML = `
                <button class="cancel-member-secondary recurring-action-button" type="button" onclick="handleCancelClick('TIME')">이 시간만 휴강</button>
                <button class="cancel-member-secondary recurring-action-button" type="button" onclick="showRecurringAdminContactEditor()">예약자 정보 수정</button>
                <details class="recurring-secondary-options">
                  <summary>기타 관리 옵션</summary>
                  <div class="recurring-secondary-content">
                    <button class="cancel-member-secondary recurring-action-button" type="button" onclick="startAdminAdditionalBooking()">이 예약자로 추가 대관</button>
                    <button class="cancel-member-secondary recurring-action-button" type="button" onclick="handleCancelClick('DAY')">이 예약자의 이 날짜 전체 휴강</button>
                    <button class="cancel-member-secondary recurring-action-button recurring-delete-button" type="button" onclick="handleCancelClick('ALL')">정기 대관 전체 취소 (영구 삭제)</button>
                    <small>선택한 시간만 휴강하는 게 아니라 반복 일정 자체를 삭제해요. 같은 반복 일정에 포함된 다른 요일도 함께 없어질 수 있어요.</small>
                  </div>
                </details>
            `;
        } else {
            cancelGroup.innerHTML = `
                <div style="display:flex; gap:10px;">
                    <button class="btn-full" onclick="handleCancelClick('TIME')" style="background:${btnColorTime}; border:none; color:white; font-weight:bold; border-radius:8px; flex:1; margin:0;">${btnTxtTime}</button>
                    <button class="btn-full" onclick="handleCancelClick('DAY')" style="background:${btnColorDay}; border:none; color:white; font-weight:bold; border-radius:8px; flex:1; margin:0;">${btnTxtDay}</button>
                </div>
            `;
        }
        if(showAdminList)btnApproveGroup.style.display='block';

    } else {
        // === [일반 사용자 모드] (수정됨) ===
        document.getElementById('dtInfo').readOnly = true;
        document.getElementById('dtContact').readOnly = true;
        document.getElementById('dtInfo').style.background = "#f1f5f9";
        document.getElementById('dtContact').style.background = "#f1f5f9";
        
        if(canSelect){
            cancelGroup.style.display='flex';
            cancelGroup.innerHTML=`
                <p id="memberCancelPopupStatus" class="cancel-member-help" role="status">내 예약을 불러오는 중이에요.</p>
                <div id="memberCancelPopupRows" class="member-cancel-popup-rows"></div>
                <button id="memberCancelPopupSubmit" class="btn-full bg-blue" type="button" disabled>선택한 예약 취소 요청</button>
            `;
        }else if(_reservationUiCellIsMine(el)){
            cancelGroup.style.display='flex';
            cancelGroup.innerHTML=`
                <button class="cancel-member-secondary" type="button" onclick="handleCancelClick('TIME')">이 시간만 취소 요청</button>
                <button class="cancel-member-secondary" type="button" onclick="handleCancelClick('DAY')">이 날짜 내 예약 전체 취소 요청</button>
            `;
        }
    }
    openModal('modalCancel');
    if(canSelect)void loadMemberCancelPopup(window.cancelTarget,el.dataset.memberStamp);
    if(showAdminList)void loadAdminApprovalPopup(window.cancelTarget);
}

function showRecurringAdminContactEditor(){
    const target=window.cancelTarget;
    if(!isAdmin||!target?.recurringCompact)return;
    const modal=document.getElementById('modalCancel');
    modal.classList.add('recurring-admin-editing');
    document.getElementById('dtInfo').focus();
}

let adminApprovalPopupSequence=0;
function sameApprovalBooker(source,row){
    const sourceOwner=source.ownerId||source.uid,rowOwner=row.ownerId||row.uid;
    if(sourceOwner||rowOwner)return Boolean(sourceOwner&&sourceOwner===rowOwner);
    const phone=value=>String(value||'').replace(/[^0-9]/g,'');
    const name=value=>String(value||'').trim();
    return Boolean(name(source.name)&&phone(source.phone)&&name(source.name)===name(row.name)&&phone(source.phone)===phone(row.phone));
}
async function mutateCheckedAdminReservations(entries,center,live,update=null){
    if(!entries.length||entries.length>128||!live())throw Error('선택한 예약을 다시 확인해 주세요.');
    return db.runTransaction(async tx=>{
        if(!live())throw Error('예약 관리 창을 다시 열어 주세요.');
        const docs=await Promise.all(entries.map(e=>tx.get(db.collection('reservations').doc(e.id))));
        for(const [i,doc] of docs.entries()){
            const d=doc.data(),e=entries[i];
            if(!d||d.status!==e.status||d.center!==center||reservationApprovalIdentity(d)!==e.identity)
                throw Error('예약이 변경되었어요. 화면을 다시 열고 확인해 주세요.');
        }
        const writeLocks=typeof slotLocksEnabled!=='undefined'&&slotLocksEnabled;
        const lockRefs=writeLocks?docs.map(doc=>{
            const d=doc.data();return db.collection('slot_locks').doc(buildSlotLockId(d.center,d.date,d.court,d.time));
        }):[];
        const locks=update&&writeLocks?await Promise.all(lockRefs.map(ref=>tx.get(ref))):[];
        if(!live())throw Error('예약 관리 창을 다시 열어 주세요.');
        if(!update)await writeCancellationGroup(tx,docs);
        if(!live())throw Error('예약 관리 창을 다시 열어 주세요.');
        for(const [i,doc] of docs.entries()){
            if(update){
                const {name,phone,uid,ownerId}=update;
                const changes={name,phone,...(uid&&ownerId?{uid,ownerId}:{})};
                tx.update(doc.ref,changes);
                if(locks[i]?.exists)tx.update(lockRefs[i],{...changes,updatedAt:new Date()});
            }else{
                tx.delete(doc.ref);
                if(writeLocks)tx.delete(lockRefs[i]);
            }
        }
    });
}
async function loadAdminApprovalPopup(target){
    const root=document.getElementById('adminApproveBtns');
    const seq=++adminApprovalPopupSequence,uid=auth.currentUser?.uid,center=currentCenter;
    const live=()=>seq===adminApprovalPopupSequence&&isAdmin&&uid&&auth.currentUser?.uid===uid&&
        window.cancelTarget===target&&currentCenter===center&&document.getElementById('modalCancel').style.display==='flex';
    if(!root||!live())return;
    root.innerHTML=`<section class="admin-approval-checklist" aria-label="이 예약자의 같은 날짜 예약">
        <strong>이 예약자의 같은 날짜 예약</strong>
        <p class="cancel-member-help" role="status">이 예약자의 예약을 불러오는 중이에요.</p>
        <div class="member-cancel-popup-rows"></div>
        <div class="admin-checklist-buttons">
          <button class="btn-full bg-blue" data-checklist-action="approve" type="button" disabled>선택 승인</button>
          <button class="cancel-member-secondary" data-checklist-action="edit" type="button" disabled>예약자 정보 수정</button>
          <button class="cancel-member-secondary admin-checklist-danger" data-checklist-action="cancel" type="button" disabled>선택 취소</button>
        </div>
    </section>`;
    const status=root.querySelector('p'),list=root.querySelector('.member-cancel-popup-rows');
    const button=root.querySelector('[data-checklist-action="approve"]');
    const edit=root.querySelector('[data-checklist-action="edit"]'),cancel=root.querySelector('[data-checklist-action="cancel"]');
    const modal=document.getElementById('modalCancel');
    const save=document.getElementById('btnEditBook');
    const hideEdit=()=>{target.applyCheckedEdit=null;modal.classList.remove('admin-checklist-editing');};
    let busy=false;
    const run=async work=>{
        if(busy||!live())return;
        busy=true;list.inert=true;
        for(const control of [button,edit,cancel,save])control.disabled=true;
        try{await work();}
        catch(e){if(live())alert(e.message||'예약을 처리하지 못했어요.');}
        finally{
            busy=false;save.disabled=false;
            if(live()){list.inert=false;list.onchange?.();}
        }
    };
    try{
        const snap=await db.collection('reservations').where('date','==',target.date).where('center','==',center).get({source:'server'});
        if(!live())return;
        const selected=snap.docs.find(doc=>doc.id===target.id);
        const original=selected?.data();
        const allowed=['PENDING','BOOKED','FIXED'];
        const sameOriginal=original&&(target.approvalIdentity
            ?reservationApprovalIdentity(original)===target.approvalIdentity
            :Boolean(target.memberStamp)&&memberGridSlotStamp(original)===target.memberStamp&&
             String(original.name||'')===String(target.name||'')&&String(original.phone||'')===String(target.phone||''));
        if(!sameOriginal||!allowed.includes(original.status)||original.center!==center||original.date!==target.date){
            status.textContent='이 예약이 변경되었어요. 코트현황을 새로고침해 주세요.';
            button.hidden=true;
            return;
        }
        const rows=snap.docs.map(doc=>({id:doc.id,d:doc.data()})).filter(({id,d})=>
            allowed.includes(d.status)&&d.date===target.date&&d.center===center&&
            (id===target.id||sameApprovalBooker(original,d)))
            .sort((a,b)=>a.d.court-b.d.court||a.d.time-b.d.time);
        const entries=new Map();
        let courtGroup=null, previousCourt=null;
        for(const {id,d} of rows){
            if(!courtGroup||d.court!==previousCourt){
                previousCourt=d.court;
                courtGroup=document.createElement('div');courtGroup.className='admin-checklist-court';
                const heading=document.createElement('strong');heading.textContent=d.court+'코트';
                courtGroup.append(heading);list.append(courtGroup);
            }
            const pending=d.status==='PENDING';
            const row=document.createElement('label');
            row.className='member-cancel-popup-row';
            const marker=document.createElement('input');
            marker.type='checkbox';marker.checked=id===target.id;
            entries.set(marker,{id,identity:reservationApprovalIdentity(d),status:d.status,date:d.date,time:d.time,court:d.court,
                name:d.name||'',phone:d.phone||'',ownerId:d.ownerId||d.uid||''});
            const title=document.createElement('strong');
            const time=h=>String(h).padStart(2,'0')+':00';
            title.textContent=time(d.time)+'~'+time(Number(d.time)+1);
            const badge=document.createElement('small');
            badge.textContent=pending?'입금 대기':d.status==='FIXED'?'정기 예약':'예약 확정';
            row.append(marker,title,badge);courtGroup.append(row);
        }
        const checked=()=>[...entries].filter(([input])=>input.checked).map(([,entry])=>entry);
        const refresh=()=>{
            const chosen=checked(),count=chosen.length;
            const pending=chosen.every(e=>e.status==='PENDING');
            button.hidden=!Array.from(entries.values()).some(e=>e.status==='PENDING');
            status.textContent=count?count+'건 선택 · 승인할 때는 입금 대기 건만 체크하세요.':'관리할 예약을 체크하세요.';
            button.disabled=busy||!count||!pending;
            edit.disabled=cancel.disabled=busy||!count;
            button.textContent=count&&pending?'선택한 '+count+'건 승인':'선택 승인';
        };
        const finish=(msg)=>{
            refreshAfterCourtMutation(center,target.date);
            if(live()){hideEdit();closeModal('modalCancel');alert(msg);}
        };
        list.onchange=()=>{hideEdit();refresh();};
        button.onclick=()=>{
            if(!live()||button.disabled)return;
            const choices=checked();
            if(!choices.length||choices.some(e=>e.status!=='PENDING')||
                !confirm(choices.length+'건을 승인할까요?\n'+buildCancelDetailText(choices)))return;
            return run(async()=>{
                const items=await approveUnchangedPending(choices);
                if(live()){alert('선택한 '+items.length+'건을 승인했어요.');finishApprove(items);}
            });
        };
        cancel.onclick=()=>{
            if(!live()||cancel.disabled)return;
            const choices=checked();
            if(!choices.length||!confirm(choices.length+'건을 취소할까요?\n'+buildCancelDetailText(choices)+'\n\n예약이 삭제되며 환불은 자동 처리되지 않아요.'))return;
            return run(async()=>{
                const backup=await recoveryBackupReservationsByIds(choices.map(e=>e.id),'관리자 선택 예약 '+choices.length+'건 취소 전','RESERVATION_DELETE');
                if(!live())return;
                await mutateCheckedAdminReservations(choices,center,live);
                if(backup&&typeof confirmBookingCancellationNotice==='function')void confirmBookingCancellationNotice(backup);
                finish('선택한 '+choices.length+'건을 취소했어요.');
            });
        };
        edit.onclick=()=>{
            if(!live()||edit.disabled)return;
            const choices=checked();
            if(!choices.length)return;
            const name=document.getElementById('dtInfo'),phone=document.getElementById('dtContact');
            name.value=choices[0].name;name.dataset.memberUid=choices[0].ownerId;phone.value=choices[0].phone;
            save.textContent='선택한 '+choices.length+'건 수정 저장';
            modal.classList.add('admin-checklist-editing');
            name.focus();
            target.applyCheckedEdit=async updateData=>{
                if(!live()||checked().map(e=>e.id).join('|')!==choices.map(e=>e.id).join('|'))return;
                if(!confirm(choices.length+'건의 예약자 이름·연락처를 수정할까요?\n'+buildCancelDetailText(choices)))return;
                await run(async()=>{
                    await recoveryBackupCollectionIds('reservations',choices.map(e=>e.id),'관리자 선택 예약 '+choices.length+'건 수정 전','ADMIN_EDIT');
                    if(!live())return;
                    await mutateCheckedAdminReservations(choices,center,live,updateData);
                    finish('선택한 '+choices.length+'건을 수정했어요.');
                });
            };
        };
        refresh();
    }catch(_){
        if(!live())return;
        status.textContent='승인 대기 예약을 불러오지 못했어요.';
        button.disabled=false;button.textContent='다시 불러오기';
        button.onclick=()=>loadAdminApprovalPopup(target);
    }
}

function handleCancelClick(mode) {
    if(isAdmin) {
        // 관리자는 즉시 삭제 로직
        processAdminCancel(mode);
    } else {
        // 사용자는 환불 팝업 로직
        processUserCancel(mode);
    }
}

async function processAdminCancel(mode) {
    try {
        const target = window.cancelTarget;
        if(!target) throw new Error("선택된 예약 정보가 없습니다.");

        // 1. 클릭한 문서의 최신 정보 가져오기
        const docRef = db.collection(target.coll).doc(target.id);
        const docSnap = await docRef.get();
        
        if(!docSnap.exists) {
            alert("이미 삭제된 예약입니다.");
            closeModal('modalCancel');
            refreshAfterCourtMutation(currentCenter,target.date,{recurring:target.coll==='recurring'});
            return;
        }
        
        const realData = docSnap.data();
        const searchName = realData.name;
        const searchPhone = realData.phone;
        const searchCenter = realData.center || currentCenter;

        // 연락처 확인 안전장치
        if ((mode === 'DAY' || mode === 'ALL') && (!searchPhone || searchPhone === 'undefined')) {
            alert("⛔ 오류: 예약자의 연락처 정보가 정확하지 않습니다.\n\n동명이인이나 다른 관리자 예약이 함께 삭제될 위험이 있어 작업을 중단합니다.\n\n👉 [수정 저장]을 통해 연락처를 명확히 입력한 후 다시 시도해주세요.");
            return;
        }

        const y = parseInt(target.date.substring(0,4));
        const m = parseInt(target.date.substring(5,7)) - 1;
        const d = parseInt(target.date.substring(8,10));
        const currentDayNum = new Date(y, m, d).getDay(); 

        // ====================================================
        // [CASE 1] 이 시간만 취소 (1건이므로 안전)
        // ====================================================
        if(mode === 'TIME') {
            if(target.coll === 'recurring') {
                if(!confirm(`[정기 예약 1건 제외]\n\n시간: ${target.time}시\n\n이 시간만 휴강 처리하시겠습니까?`)) return;
                
                if (typeof recoveryBackupSnapshots === 'function') {
                    await recoveryBackupSnapshots('recurring', [docSnap], `정기예약 ${target.date} ${target.time}시 휴강 처리 전`, 'RECURRING_EXCEPTION');
                }
                await docRef.update({
                    exceptionDates: firebase.firestore.FieldValue.arrayUnion(target.date)
                });
                alert("선택하신 시간만 제외되었습니다.");
            } else {
                if(!confirm(`[일반 예약 1건 취소]\n\n시간: ${target.time}시\n\n이 예약만 취소하시겠습니까?`)) return;
                window.__RECOVERY_LABEL__ = `일반예약 ${target.date} ${target.time}시 1건 취소 전`;
                try { await deleteReservationsWithLocksByIds([target.id]); } finally { window.__RECOVERY_LABEL__ = ''; }
                alert('취소되었습니다.');
            }
        } 
        
        // ====================================================
        // [CASE 2] 이 날짜 전체 취소 (안전장치: 목록 미리보기)
        // ====================================================
        else if(mode === 'DAY') {
            if(target.coll === 'recurring') {
                // 정기 예약
                const snap = await db.collection("recurring")
                    .where("name", "==", searchName)
                    .where("phone", "==", searchPhone)
                    .where("center", "==", searchCenter)
                    .get();
                
                if(snap.empty) throw new Error("데이터를 찾을 수 없습니다.");

                // 대상 추려내기
                let targetDocs = [];
                let timeListStr = "";
                
                snap.forEach(doc => {
                    const rData = doc.data();
                    if(rData.weekDays && rData.weekDays.includes(currentDayNum)) {
                        targetDocs.push(doc);
                        timeListStr += `[${rData.time}시] `;
                    }
                });

                if(targetDocs.length === 0) return alert("오늘 날짜에 해당하는 정기 예약이 없습니다.");

                // 🔥 [안전장치] 사용자에게 삭제 목록 확인
                const msg = `[안전 확인 - 정기 휴강]\n\n` +
                            `예약자: ${searchName}\n` +
                            `연락처: ${searchPhone}\n` +
                            `날짜: ${target.date}\n` +
                            `대상 시간: ${timeListStr}\n\n` +
                            `총 ${targetDocs.length}건을 정말 휴강 처리하시겠습니까?`;

                if(!confirm(msg)) return; // 취소 누르면 중단

                if (typeof recoveryBackupSnapshots === 'function') {
                    await recoveryBackupSnapshots('recurring', targetDocs, `정기예약 ${searchName} ${target.date} 당일 휴강 처리 전`, 'RECURRING_EXCEPTION');
                }
                const batch = db.batch();
                targetDocs.forEach(doc => {
                    batch.update(doc.ref, {
                        exceptionDates: firebase.firestore.FieldValue.arrayUnion(target.date)
                    });
                });
                
                await batch.commit();
                alert("처리되었습니다.");

            } else {
                // 일반 예약
                const snap = await db.collection("reservations")
                    .where("date", "==", target.date)
                    .where("name", "==", searchName)
                    .where("phone", "==", searchPhone)
                    .where("center", "==", searchCenter)
                    .get();
                
                if(snap.empty) throw new Error("취소할 내역이 없습니다.");

                let timeListStr = "";
                snap.forEach(doc => { timeListStr += `[${doc.data().time}시] `; });

                // 🔥 [안전장치]
                const msg = `[안전 확인 - 당일 전체 취소]\n\n` +
                            `예약자: ${searchName}\n` +
                            `연락처: ${searchPhone}\n` +
                            `날짜: ${target.date}\n` +
                            `대상 시간: ${timeListStr}\n\n` +
                            `위 ${snap.size}건의 예약을 모두 삭제하시겠습니까?`;

                if(!confirm(msg)) return;

                const ids = snap.docs.map(doc => doc.id);
                window.__RECOVERY_LABEL__ = `${searchName} ${target.date} 당일 예약 ${ids.length}건 취소 전`;
                try { await deleteReservationsWithLocksByIds(ids); } finally { window.__RECOVERY_LABEL__ = ''; }
                alert('일괄 취소되었습니다.');
            }
        } 
        
        // ====================================================
        // [CASE 3] 앞으로의 전체 취소 (영구 삭제)
        // ====================================================
        else if(mode === 'ALL') {
            if(target.coll !== 'recurring') return;

            const snap = await db.collection("recurring")
                .where("name", "==", searchName)
                .where("phone", "==", searchPhone)
                .where("center", "==", searchCenter)
                .get();

            if(snap.empty) throw new Error("데이터가 없습니다.");

            let targetDocs = [];
            let timeListStr = "";

            snap.forEach(doc => {
                const rData = doc.data();
                if(rData.weekDays && rData.weekDays.includes(currentDayNum)) {
                    targetDocs.push(doc);
                    timeListStr += `[${rData.time}시] `;
                }
            });

            if(targetDocs.length === 0) return alert("해당 요일의 규칙을 찾지 못했습니다.");

            // 🔥 [안전장치]
            const msg = `⚠️ [정기 대관 전체 취소 · 영구 삭제]\n\n` +
                        `예약자: ${searchName} (${searchPhone})\n` +
                        `대상 요일의 시간: ${timeListStr}\n\n` +
                        `이 정기 대관의 반복 일정(${targetDocs.length}개 규칙)을 영구 삭제할까요?\n` +
                        `(삭제한 규칙에 속한 다른 요일 일정도 없어질 수 있습니다.)`;

            if(!confirm(msg)) return;

            if (typeof recoveryBackupSnapshots === 'function') {
                await recoveryBackupSnapshots('recurring', targetDocs, `${searchName} 정기예약 ${targetDocs.length}건 영구삭제 전`, 'RECURRING_DELETE');
            }
            const batch = db.batch();
            targetDocs.forEach(doc => batch.delete(doc.ref));
            await batch.commit();
            alert("영구 삭제되었습니다.");
        }

        closeModal('modalCancel');
        if(target.coll==='recurring')refreshAfterCourtMutation(searchCenter,target.date,{recurring:true});
        _invalidateMyReservedDatesCache(searchCenter, searchPhone);
        drawCalendar();

    } catch(err) {
        console.error(err);
        alert("작업 실패: " + err.message);
    }
}

async function processUserCancel(mode) {
    const target = window.cancelTarget;
    let targetList = [];

    if (!target || !target.id) {
        alert("선택된 예약 정보가 없습니다.");
        return;
    }

    const targetCenter=target.center||String(target.id).split("_")[0];
    if(!["국제","능동","동부","원도심"].includes(targetCenter))return alert("예약 구장을 확인할 수 없습니다.");
    // 최신 DB 상태를 기준으로 판단해야 승인 후에도 가승인 취소 문자로 잘못 나가지 않습니다.
    async function getLatestReservationStatus(item) {
        try {
            const ref = db.collection(item.coll || 'reservations').doc(item.id);
            const doc = await ref.get({source:"server"});
            if (doc.exists) {
                const d = doc.data() || {};
                return {
                    id: doc.id,
                    coll: item.coll || 'reservations',
                    date: d.date || item.date,
                    center: d.center || targetCenter,
                    unitQuoteWon: d.unitQuoteWon,
                    time: d.time !== undefined ? d.time : item.time,
                    court: d.court !== undefined ? d.court : item.court,
                    status: d.status || item.status || 'BOOKED',
                    name: d.name || target.name || (currentUser ? currentUser.name : '회원'),
                    phone: d.phone || target.phone || (currentUser ? currentUser.phone : '')
                };
            }
        } catch (e) {
            console.warn('예약 최신 상태 확인 실패:', e);
        }
        return null; // no stale status or contact fallback
    }

    // 1. 취소 대상 목록 확보
    if (mode === 'TIME' || mode === 'ONE') {
        targetList.push(await getLatestReservationStatus({
            id: target.id,
            coll: target.coll || 'reservations',
            date: target.date,
            time: target.time,
            court: target.court,
            status: target.status
        }));

    } else if (mode === 'DAY' || mode === 'ALL') {
        const snap = await db.collection("reservations")
            .where("date", "==", target.date)
            .where("phone", "==", target.phone)
            .where("center", "==", targetCenter)
            .get();

        const latestPromises = [];
        snap.forEach(doc => {
            const d = doc.data() || {};
            latestPromises.push(getLatestReservationStatus({
                id: doc.id,
                coll: 'reservations',
                date: d.date,
                time: d.time,
                court: d.court,
                status: d.status
            }));
        });
        targetList = await Promise.all(latestPromises);
    } else {
        alert("취소 방식이 올바르지 않습니다.");
        return;
    }

    // 삭제/취소된 문서 등은 제외
    if(targetList.some(item=>!item||item.center!==targetCenter))return alert('예약 구장 또는 최신 상태를 확인할 수 없습니다. 다시 시도해 주세요.');
    targetList = targetList.filter(item => item && item.id && item.status !== 'CANCELED');

    if (targetList.length === 0) return alert("취소할 내역이 없습니다.");
    closeModal('modalCancel');

    // 2. 최신 상태 기준 분기
    const hasBooked = targetList.some(item => item.status === 'BOOKED' || item.status === 'FIXED');
    const allPending = targetList.every(item => item.status === 'PENDING');

    if (hasBooked) {
        // 승인/확정 이후: 환불 규정 확인 후 게시판 취소 신청으로 이동
        openRefundPopup(targetList);
        return;
    }

    if (!allPending) {
        alert("예약 상태를 확인할 수 없습니다. 새로고침 후 다시 시도해주세요.");
        scheduleLoadDB(0);
        return;
    }

    // 3. 가승인 상태만 문자 취소 요청
    if (!confirm("가승인 취소 요청을 접수할까요?\n관리자 앱 알림을 요청하고 문자 앱도 엽니다. 문자는 직접 보내 주세요.")) return;
    if(typeof queueBookingCancelNotice==='function')await queueBookingCancelNotice({ids:targetList.map(t=>t.id)});

    const userName = currentUser ? currentUser.name : "회원";

    let details = "";
    targetList
        .sort((a, b) => (a.time || 0) - (b.time || 0))
        .forEach(t => {
            const courtText = t.court ? `${t.court}코트 ` : '';
            details += `- ${t.date} ${courtText}${t.time}:00\n`;
        });

    const msgBody = `[가승인 취소 요청]\n신청자: ${userName}\n\n${details}\n위 가승인 예약을 취소해 주세요.`;

    await openVenueAdminSms(targetCenter,msgBody);
}

let adminBatchGridScope = "";
let adminBatchSelectionScope = "";
let adminBatchBusy = false;

function adminBatchScope() {
    return JSON.stringify([currentCenter, document.getElementById('hiddenDate')?.value || '']);
}

function adminBatchReservationIdentity(d) {
    return JSON.stringify([reservationApprovalIdentity(d), d.status || '', d.ownerId || '',
        d.startDate || '', d.endDate || '', d.weekDays || [], d.excludeHoliday === true]);
}

function adminBatchCellEntry(el) {
    const {id, coll, c, t, adminBatchIdentity: identity} = el.dataset;
    if (!id || !identity || !['reservations','recurring'].includes(coll) ||
        !['booked','fixed','pending'].some(status => el.classList.contains(status))) return null;
    return {id, coll, center: currentCenter, date: document.getElementById('hiddenDate').value,
        court: Number(c), time: Number(t), identity};
}

function adminBatchEntryKey(entry) {
    return JSON.stringify([entry.coll, entry.id, entry.center, entry.date, entry.court, entry.time, entry.identity]);
}

function syncAdminBatchScope() {
    const scope = adminBatchScope();
    if (isAdmin && adminBatchSelectionScope === scope) return;
    adminBatchSelectionScope = scope;
    deleteQueue = [];
    document.querySelectorAll('.delete-select').forEach(el => el.classList.remove('delete-select'));
    if (!isAdmin) {
        isBatchMode = false;
        const toggle = document.getElementById('chkBatchDel');
        if (toggle) toggle.checked = false;
    }
}

function updateAdminBatchButton() {
    const button = document.getElementById('btnBatchExec');
    if (!button) return;
    const count = isAdmin && isBatchMode ? deleteQueue.length : 0;
    button.style.display = count ? 'inline-block' : 'none';
    button.textContent = adminBatchBusy ? '처리 중' : count + '건 취소';
    button.disabled = !count || adminBatchBusy || loadDBInFlight || adminBatchGridScope !== adminBatchScope();
}

function renderAdminBatchSelection() {
    syncAdminBatchScope();
    const keys = new Set(deleteQueue.map(adminBatchEntryKey));
    const visible = new Set();
    const active = isAdmin && isBatchMode && adminBatchGridScope === adminBatchScope();
    document.querySelectorAll('.data-cell').forEach(el => {
        const entry = active && adminBatchCellEntry(el);
        const key = entry && adminBatchEntryKey(entry);
        const checked = Boolean(key && keys.has(key));
        el.classList.toggle('delete-select', checked);
        if (checked) visible.add(key);
    });
    deleteQueue = deleteQueue.filter(entry => visible.has(adminBatchEntryKey(entry)));
    updateAdminBatchButton();
}

function toggleBatchMode() {
    const toggle = document.getElementById('chkBatchDel');
    if (adminBatchBusy) { toggle.checked = isBatchMode; return; }
    isBatchMode = isAdmin && toggle.checked;
    deleteQueue = [];
    renderAdminBatchSelection();
}

function toggleAdminBatchCell(el) {
    if (!isAdmin || !isBatchMode || adminBatchBusy || adminBatchGridScope !== adminBatchScope()) return;
    syncAdminBatchScope();
    const entry = adminBatchCellEntry(el);
    if (!entry) return;
    const key = adminBatchEntryKey(entry);
    const index = deleteQueue.findIndex(item => adminBatchEntryKey(item) === key);
    if (index < 0) deleteQueue.push(entry);
    else deleteQueue.splice(index, 1);
    renderAdminBatchSelection();
}

async function doBatchDelete() {
    if (!isAdmin || !isBatchMode || adminBatchBusy || loadDBInFlight || adminBatchGridScope !== adminBatchScope()) return;
    renderAdminBatchSelection();
    if (!deleteQueue.length) return;
    const entries = [...deleteQueue].sort((a,b) => a.court-b.court || a.time-b.time);
    const details = entries.map(item => item.court + '코트 ' + item.time + '시' +
        (item.coll === 'recurring' ? ' (정기 휴강)' : '')).join('\n');
    if (!confirm(entries[0].date + ' · ' + entries[0].center + '\n' +
        '선택한 ' + entries.length + '건을 취소할까요?\n\n' + details +
        '\n\n정기 대관은 선택한 날짜·시간만 휴강하고, 일반 예약은 삭제합니다.')) return;

    const scope = adminBatchScope();
    const uid = auth.currentUser?.uid;
    const stillActive = () => isAdmin && uid && auth.currentUser?.uid === uid && adminBatchScope() === scope;
    const recurringQueue = entries.filter(item => item.coll === 'recurring');
    const reservationIds = entries.filter(item => item.coll === 'reservations').map(item => item.id);
    let recurringChanged = false;
    adminBatchBusy = true;
    updateAdminBatchButton();

    try {
        const docs = await Promise.all(entries.map(item => db.collection(item.coll).doc(item.id).get({source:'server'})));
        if (!stillActive()) throw Error('날짜나 구장이 바뀌었어요. 다시 선택해 주세요.');
        if (docs.some((doc,i) => {
            const item=entries[i], d=doc.data();
            return !d || adminBatchReservationIdentity(d) !== item.identity ||
                (item.coll === 'recurring' && !recurringRuleMatchesDate(d,item.date));
        })) {
            refreshAfterCourtMutation(entries[0].center,entries[0].date);
            if(recurringQueue.length)refreshAfterCourtMutation(entries[0].center,entries[0].date,{recurring:true});
            throw Error('선택한 예약이 바뀌었어요. 갱신된 화면에서 확인해 주세요.');
        }
        if (recurringQueue.length) {
            if (typeof recoveryBackupCollectionIds === 'function') {
                await recoveryBackupCollectionIds('recurring', recurringQueue.map(item => item.id), `달력 일괄처리 정기예약 ${recurringQueue.length}건 변경 전`, 'RECURRING_EXCEPTION');
            }
            if (!stillActive()) throw Error('날짜나 구장이 바뀌었어요. 다시 선택해 주세요.');
            const batch = db.batch();
            recurringQueue.forEach(item => {
                const ref = db.collection(item.coll).doc(item.id);
                batch.update(ref, {
                    exceptionDates: firebase.firestore.FieldValue.arrayUnion(item.date)
                });
            });
            await batch.commit();
            recurringChanged = true;
        }

        if (reservationIds.length) {
            if (!stillActive()) throw Error('날짜나 구장이 바뀌었어요. 처리된 항목을 다시 확인해 주세요.');
            window.__RECOVERY_LABEL__ = `달력 일괄삭제 일반예약 ${reservationIds.length}건 실행 전`;
            try { await deleteReservationsWithLocksByIds(reservationIds); } finally { window.__RECOVERY_LABEL__ = ''; }
        }

        alert('처리가 완료되었습니다.');
        const toggle = document.getElementById('chkBatchDel');
        toggle.checked = false;
        isBatchMode = false;
        deleteQueue = [];
        renderAdminBatchSelection();
    } catch(e) {
        alert('오류 발생: ' + e.message);
    } finally {
        if(recurringChanged)refreshAfterCourtMutation(entries[0].center,entries[0].date,{recurring:true});
        adminBatchBusy = false;
        updateAdminBatchButton();
    }
}

async function deleteGroupBooking(ids, collectionName) {
    if(!collectionName) collectionName = "reservations"; 

    // ▼▼▼ [추가] 정기 예약 삭제 시 선택 옵션 제공 ▼▼▼
    if (collectionName === 'recurring') {
        // 정기 예약인 경우 - 같은 이름의 모든 예약 찾기
        const uniqueIds = [...new Set(ids)];
        
        // 첫 번째 예약 정보 가져오기
        const firstDoc = await db.collection('recurring').doc(uniqueIds[0]).get();
        if (!firstDoc.exists) {
            alert('예약 정보를 찾을 수 없습니다.');
            return;
        }
        
        const targetName = firstDoc.data().name;
        
        // 같은 이름의 모든 정기 예약 찾기
        const allSameNameDocs = await db.collection('recurring')
            .where('name', '==', targetName)
            .where('center', '==', currentCenter)
            .get();
        
        const allIds = allSameNameDocs.docs.map(doc => doc.id);
        const totalCount = allIds.length;
        const selectedCount = uniqueIds.length;
        
        // 선택 옵션 제공
        const choice = confirm(
            `${targetName}님의 정기 예약 삭제 옵션을 선택하세요:\n\n` +
            `[확인] → 이 시간대만 삭제 (${selectedCount}건)\n` +
            `         다른 시간대는 유지되며, 월 이용료도 유지됩니다.\n\n` +
            `[취소] → 모든 정기 예약 일괄 삭제 (${totalCount}건)\n` +
            `         ${targetName}님의 모든 예약과 월 이용료가 삭제됩니다.`
        );
        
        let idsToDelete;
        if (choice) {
            // 확인 = 선택한 시간대만 삭제
            idsToDelete = uniqueIds;
            if (!confirm(`선택한 ${selectedCount}건만 삭제하시겠습니까?\n(다른 시간대와 월 이용료는 유지됩니다)`)) {
                return;
            }
        } else {
            // 취소 = 모든 예약 일괄 삭제
            idsToDelete = allIds;
            if (!confirm(`${targetName}님의 모든 정기 예약 ${totalCount}건을 삭제하시겠습니까?\n월 이용료도 함께 제거됩니다.`)) {
                return;
            }
        }
        
        // 삭제 실행 전 자동 복구점
        if (typeof recoveryBackupCollectionIds === 'function') {
            await recoveryBackupCollectionIds('recurring', idsToDelete, `${targetName} 정기예약 ${idsToDelete.length}건 삭제 전`, 'RECURRING_DELETE');
        }
        const batch = db.batch();
        idsToDelete.forEach(id => {
            batch.delete(db.collection('recurring').doc(id));
        });

        await batch.commit();
        refreshAfterCourtMutation(currentCenter,null,{recurring:true});
        alert("삭제되었습니다.");
        
        // 화면 새로고침
        if(document.getElementById('btnListAll')?.classList.contains('bg-blue')) loadAllRes('all');
        else if(document.getElementById('btnListFix')?.classList.contains('bg-blue')) loadAllRes('recurring');
        else loadAllRes('general');
        
        
        return;
    }
    // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲

    // 일반/단체 예약 삭제
    const msg = `그룹에 포함된 예약 ${ids.length}건을 모두 취소하시겠습니까?`;
    if(!confirm(msg)) return;
    
    const uniqueIds = [...new Set(ids)];
    window.__RECOVERY_LABEL__ = `그룹 일반예약 ${uniqueIds.length}건 삭제 전`;
    deleteReservationsWithLocksByIds(uniqueIds).then(() => {
        alert('삭제되었습니다.');
        // 화면 새로고침
        if(document.getElementById('btnListAll')?.classList.contains('bg-blue')) loadAllRes('all');
        else if(document.getElementById('btnListFix')?.classList.contains('bg-blue')) loadAllRes('recurring');
        else loadAllRes('general');
        

    }).catch(err => alert('삭제 실패: ' + err.message))
      .finally(() => { window.__RECOVERY_LABEL__ = ''; });
}

function openGroupDetail(jsonStr) {
    const data = JSON.parse(decodeURIComponent(jsonStr));
    const details = data.details;
    const collectionName = data.collection; 
    const theme = data.theme; 
    
    details.sort((a,b) => {
        if(a.court !== b.court) return a.court - b.court;
        return a.time - b.time;
    });

    const listContainer = document.getElementById('groupDetailList');
    listContainer.innerHTML = "";
    listContainer.dataset.collection = collectionName;

    const modalTitle = document.querySelector('#modalGroupDetail .modal-head');
    
    // [중요] 버튼을 '삭제 모드'로 초기화
    const actionBtn = document.getElementById('btnGroupAction');
    actionBtn.innerText = "선택한 항목 삭제하기";
    actionBtn.className = "btn-full bg-red";
    actionBtn.onclick = doPartialGroupDelete; // 삭제 함수 연결

    if (theme === 'purple') {
        modalTitle.innerText = "🏢 단체 대관 상세 / 관리";
        modalTitle.style.color = "#7c3aed"; 
    } else if (theme === 'orange') {
        modalTitle.innerText = "🔄 정기 예약 상세 / 관리";
        modalTitle.style.color = "#ea580c"; 
    } else if (theme === 'pending') {
        modalTitle.innerText = "⏳ 가승인(대기) 상세 / 관리";
        modalTitle.style.color = "#059669"; 
    } else {
        modalTitle.innerText = "📅 일반 예약 상세 / 관리";
        modalTitle.style.color = "#2563eb"; 
    }

    details.forEach(item => {
        const div = document.createElement('div');
        div.style.padding = "10px";
        div.style.borderBottom = "1px solid #f1f5f9";
        div.style.display = "flex";
        div.style.alignItems = "center";
        
        div.innerHTML = `
            <label style="display:flex; align-items:center; width:100%; cursor:pointer;">
                <input type="checkbox" class="chk-part-del" value="${item.id}" style="width:20px; height:20px; margin-right:12px; accent-color:#ef4444;">
                <span style="font-weight:700; color:#333; margin-right:8px;">${item.court}코트</span>
                <span style="color:#64748b;">${item.time}:00 ~ ${item.time+1}:00</span>
            </label>
        `;
        listContainer.appendChild(div);
    });

    openModal('modalGroupDetail');
}


function openPendingCancellationNotice(target) {
    if(!isAdmin||!target?.details?.length)return;
    const uid=auth.currentUser?.uid;
    const list=document.getElementById('groupDetailList');
    const title=document.querySelector('#modalGroupDetail .modal-head');
    const action=document.getElementById('btnGroupAction');
    title.textContent='가예약 취소 요청 처리'+(target.name?' · '+target.name:'');
    title.style.color='#b91c1c';
    list.replaceChildren();
    const help=document.createElement('p');
    help.textContent='요청된 시간만 표시됩니다. 체크한 시간만 취소하며, 입금 내역은 취소 전에 확인해 주세요.';
    list.append(help);
    const selected=new Map();
    for(const entry of target.details){
        const label=document.createElement('label');
        label.style.cssText='display:flex;align-items:center;gap:8px;min-height:42px';
        const input=document.createElement('input');
        input.type='checkbox';input.checked=true;
        label.append(input,document.createTextNode(entry.date+' · '+entry.court+'코트 '+entry.time+':00'));
        list.append(label);selected.set(input,entry);
    }
    action.className='btn-full bg-red';
    action.style.background='';
    action.textContent='선택한 가예약 취소';
    action.onclick=async()=>{
        if(!isAdmin||!uid||auth.currentUser?.uid!==uid)return;
        const entries=[...selected].filter(([input])=>input.checked).map(([,entry])=>entry);
        if(!entries.length)return alert('취소할 가예약을 선택해 주세요.');
        if(!confirm('선택한 가예약 '+entries.length+'건을 취소할까요? 이미 확정되었거나 다른 예약으로 바뀐 시간은 취소되지 않습니다.'))return;
        action.disabled=true;
        try{
            const backup=await recoveryBackupReservationsByIds(entries.map(e=>e.id),
                '가예약 취소 요청 '+entries.length+'건 처리 전','RESERVATION_DELETE');
            await db.runTransaction(async tx=>{
                if(!isAdmin||auth.currentUser?.uid!==uid)throw Error('관리자 계정으로 다시 로그인해 주세요.');
                const docs=await Promise.all(entries.map(e=>tx.get(db.collection('reservations').doc(e.id))));
                for(const [i,doc] of docs.entries()){
                    const d=doc.data();
                    if(d?.status!=='PENDING'||d.center!==(entries[i].center||target.center||'국제')||reservationApprovalIdentity(d)!==entries[i].identity||
                        Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00')<=Date.now())
                        throw Error('예약 상태가 바뀌었어요. 알림을 다시 열어 최신 상태를 확인해 주세요.');
                }
                await writeCancellationGroup(tx,docs);
                for(const doc of docs){
                    const d=doc.data();
                    tx.delete(doc.ref);
                    if(slotLocksEnabled)tx.delete(db.collection('slot_locks').doc(buildSlotLockId(d.center,d.date,d.court,d.time)));
                }
            });
            for(const entry of entries)refreshAfterCourtMutation(entry.center||target.center||'국제',entry.date);
            if(backup&&typeof confirmBookingCancellationNotice==='function')void confirmBookingCancellationNotice(backup);
            closeModal('modalGroupDetail');
            goTab('list');
            alert('선택한 가예약이 취소되었어요.');
        }catch(error){alert(error.message||'가예약을 취소하지 못했어요.');}
        finally{action.disabled=false;}
    };
    openModal('modalGroupDetail');
}

async function doPartialGroupDelete() {
    const checked = document.querySelectorAll('.chk-part-del:checked');
    if(checked.length === 0) return alert('삭제할 항목을 선택하세요.');

    const collectionName = document.getElementById('groupDetailList').dataset.collection || 'reservations';

    if(!confirm(`선택한 ${checked.length}건을 삭제하시겠습니까?`)) return;

    try {
        if (collectionName === 'recurring') {
            const idsToDelete = Array.from(checked).map(el => el.value);
            if (typeof recoveryBackupCollectionIds === 'function') {
                await recoveryBackupCollectionIds('recurring', idsToDelete, `정기예약 부분삭제 ${idsToDelete.length}건 실행 전`, 'RECURRING_DELETE');
            }
            const batch = db.batch();
            checked.forEach(el => batch.delete(db.collection(collectionName).doc(el.value)));
            await batch.commit();
            refreshAfterCourtMutation(currentCenter,null,{recurring:true});
        } else {
            const idsToDelete = Array.from(checked).map(el => el.value);
            window.__RECOVERY_LABEL__ = `일반예약 부분삭제 ${idsToDelete.length}건 실행 전`;
            try { await deleteReservationsWithLocksByIds(idsToDelete); } finally { window.__RECOVERY_LABEL__ = ''; }
        }

        alert('선택한 항목이 취소되었습니다.');
        closeModal('modalGroupDetail');

        if(document.getElementById('btnListAll').classList.contains('bg-blue')) loadAllRes('all');
        else if(document.getElementById('btnListFix').classList.contains('bg-blue')) loadAllRes('recurring');
        else if(document.getElementById('btnListPend') && document.getElementById('btnListPend').classList.contains('bg-blue')) loadAllRes('pending');
        else loadAllRes('general');
    } catch(err) {
        alert('삭제 실패: ' + err.message);
    }
}

async function doApprove(mode) {
    const target = window.cancelTarget;
    if (!isAdmin || target?.coll !== 'reservations' || !target.approvalIdentity) return;
    try {
        if (mode === 'ONE') {
            if (!confirm("이 시간의 예약만 입금 확인(승인) 하시겠습니까?")) return;
            await approveUnchangedPending([{id:target.id,identity:target.approvalIdentity}]);
            alert("승인되었습니다.");
            finishApprove([target],target);
            return;
        }
        if (!confirm(`'${target.name}'님의 ${target.date} 예약을 일괄 승인 하시겠습니까?`)) return;
        const snap = await db.collection('reservations').where('date','==',target.date)
            .where('phone','==',target.phone).where('center','==',currentCenter).where('status','==','PENDING').get({source:'server'});
        const entries = snap.docs.map(doc=>({id:doc.id,identity:reservationApprovalIdentity(doc.data())}));
        if (!entries.some(e=>e.id === target.id && e.identity === target.approvalIdentity))
            throw new Error('선택한 예약이 취소되었거나 변경되었습니다. 새로고침 후 확인하세요.');
        const items = await approveUnchangedPending(entries);
        alert(`총 ${items.length}건이 일괄 승인되었습니다.`);
        finishApprove(items,target);
    } catch (err) {
        alert("승인 실패: "+err.message);
        scheduleLoadDB(0);
    }
}

function openBookingApprovalContact(id,phone,smsMessage){
    if(!isAdmin)return;
    if(typeof openManualMemberNotice==='function'){
        void openManualMemberNotice('reservations',id,{smsPhone:phone,smsMessage,
            message:'입금이 확인되어 예약이 확정되었습니다. 앱의 내 예약에서 코트와 시간을 확인해 주세요.'});
        return;
    }
    if(phone&&confirm("회원에게 '입금 확인 및 예약 확정' 안내 문자를 보내시겠습니까?")){
        const separator=/iphone|ipad|ipod/i.test(navigator.userAgent)?'&':'?';
        const link='sms:'+phone+separator+'body='+encodeURIComponent(smsMessage);
        if(APP_ENV.isDevelopment)devEffect('sms-mock',link);else location.href=link;
    }
}

function finishApprove(items,target=window.cancelTarget){
    closeModal('modalCancel');
    if(!target||!items.length)return;
    const centerName=CENTERS[target.center||currentCenter].name;
    const timeStr=items.length===1?items[0].time+'시':items[0].time+'시 등 총 '+items.length+'건';
    const msg=['['+centerName+']',target.name+'님, 입금 확인되었습니다.','예약이 최종 확정되었습니다.','일시: '+target.date+' '+timeStr].join('\n');
    openBookingApprovalContact(target.id,target.phone,msg);
}

async function doEdit() {
    const target = window.cancelTarget;
    if(!target) return;
    if(!isAdmin) return alert("관리자만 수정할 수 있습니다.");
    const applyCheckedEdit=target.checklistActive?target.applyCheckedEdit:null;

    const newName = document.getElementById('dtInfo').value.trim();
    const newPhone = document.getElementById('dtContact').value.trim();
    if(!newName || !newPhone) return alert("이름과 연락처를 입력해주세요.");

    // [2026-09-22] 관리자 회원선택/이름+전화번호 일치 시 회원 UID까지 함께 연결
    let editMemberUid = (document.getElementById('dtInfo').dataset.memberUid || '').trim();
    if (!editMemberUid && typeof window.resolveAdminMemberByNamePhone === 'function') {
        try {
            const matched = await window.resolveAdminMemberByNamePhone(newName, newPhone);
            if (matched) editMemberUid = matched.uid || '';
        } catch(e) { console.warn('수정 회원 UID 확인 실패:', e); }
    }

    // [추가] 정기 예약 관련 데이터 가져오기
    let updateData = { name: newName, phone: newPhone };
    if (editMemberUid) { updateData.uid = editMemberUid; updateData.ownerId = editMemberUid; }
    
    if (target.isRecur) {
        const newStart = document.getElementById('editStart').value;
        const newEnd = document.getElementById('editEnd').value;
        const newTime = parseInt(document.getElementById('editTime').value);
        const newCourt = parseInt(document.getElementById('editCourt').value);

        if(!newStart || !newEnd || !newTime || !newCourt) {
            return alert("기간, 시간, 코트를 모두 입력해주세요.");
        }
        
        // 업데이트할 필드 추가
        updateData.startDate = newStart;
        updateData.endDate = newEnd;
        updateData.time = newTime;
        updateData.court = newCourt;
    }

    if(target.checklistActive){
        if(!applyCheckedEdit||applyCheckedEdit!==target.applyCheckedEdit||window.cancelTarget!==target)
            return alert('수정할 예약을 체크한 뒤 예약자 정보 수정 버튼을 눌러 주세요.');
        return applyCheckedEdit(updateData);
    }
    if(!confirm("정보를 수정하시겠습니까?")) return;

    try {
        const ids = target.ids || [target.id];
        if (typeof recoveryBackupCollectionIds === 'function') {
            await recoveryBackupCollectionIds(target.coll, ids, `예약 정보 수정 전 (${ids.length}건)`, 'ADMIN_EDIT');
        }
        const batch = db.batch();
        
        ids.forEach(docId => {
            const ref = db.collection(target.coll).doc(docId);
            batch.update(ref, updateData);

            // 관리자 1회 예약은 reservations와 slot_locks가 한 쌍입니다.
            // 예약자 이름/전화번호 수정 시 잠금 문서도 같이 맞춰야
            // 이후 화면 갱신/중복검사에서 예전 정보가 다시 보이지 않습니다.
            if (target.coll === 'reservations' && typeof slotLocksEnabled !== 'undefined' && slotLocksEnabled) {
                const lockRef = db.collection('slot_locks').doc(docId);
                batch.set(lockRef, {
                    name: newName,
                    phone: newPhone,
                    ...(editMemberUid ? { uid: editMemberUid, ownerId: editMemberUid } : {}),
                    updatedAt: new Date()
                }, { merge: true });
            }
        });
        
        await batch.commit();

        // 수정 직후 화면에서 예전 캐시가 다시 그려지지 않도록 먼저 무효화합니다.
        if (target.coll === 'recurring') {
            if (typeof _invalidateRecurringCache === 'function') _invalidateRecurringCache(currentCenter);
        } else {
            if (typeof _invalidateReservationsCache === 'function') _invalidateReservationsCache(currentCenter);
        }

        closeModal('modalCancel');

        // 저장 완료 즉시 현재 화면을 다시 읽어 수정 내용을 바로 표시합니다.
        if(document.getElementById('view-list').classList.contains('active')) {
            if(document.getElementById('btnListFix').classList.contains('bg-blue')) await loadAllRes('recurring');
            else await loadAllRes('general');
        } else {
            scheduleLoadDB(0);
        }

        alert("수정되었습니다. 화면에 바로 반영했습니다.");
    } catch(err) {
        alert("수정 중 오류 발생: " + err.message);
    }
}

async function checkOverlap(center, court, time, isRecur, oneDate, weekDays, start, end) {
    // 1. 기존 일반 예약(reservations)과 겹치는지 확인
    const resSnap = await db.collection("reservations")
        .where("center", "==", center)
        .where("court", "==", court)
        .where("time", "==", time)
        .get();

    if (!resSnap.empty) {
        for (const doc of resSnap.docs) {
            const r = doc.data();
            
            // [A] 내가 '일반 예약'을 넣으려는데, 이미 같은 날짜에 예약이 있는 경우
            if (!isRecur && r.date === oneDate) {
                return `${r.date} ${r.time}시에 '${r.name}'님의 예약이 이미 있습니다.`;
            }

            // [B] 내가 '정기 대관'을 넣으려는데, 그 기간 사이에 일반 예약이 끼어있는 경우
            if (isRecur) {
                // 예약 날짜가 정기대관 시작~종료일 사이인지?
                if (r.date >= start && r.date <= end) {
                    // 그리고 요일이 일치하는지?
                    const rDay = new Date(r.date).getDay();
                    if (weekDays.includes(rDay)) {
                        return `기간 중 ${r.date}(${getDayName(r.date)})에 '${r.name}'님의 기존 예약이 있습니다.`;
                    }
                }
            }
        }
    }

    // 2. 기존 정기 대관(recurring)과 겹치는지 확인
    const recSnap = await db.collection("recurring")
        .where("center", "==", center)
        .where("court", "==", court)
        .where("time", "==", time)
        .get();

    if (!recSnap.empty) {
        for (const doc of recSnap.docs) {
            const r = doc.data();
            
            // 요일이 겹치는지 확인 (교집합이 있는지)
            const myDays = isRecur ? weekDays : [new Date(oneDate).getDay()];
            const conflictDay = r.weekDays ? r.weekDays.find(d => myDays.includes(d)) : null;

            if (conflictDay !== undefined && conflictDay !== null) {
                // 기간도 겹치는지 확인
                // (내가 넣으려는 날짜/기간)과 (기존 정기대관 기간)이 겹치나?
                const myStart = isRecur ? start : oneDate;
                const myEnd = isRecur ? end : oneDate;
                
                // 기간 겹침 공식: (A시작 <= B종료) && (A종료 >= B시작)
                if (myStart <= (r.endDate || "2999-12-31") && myEnd >= (r.startDate || "2000-01-01")) {
                     return `기존 정기대관 '${r.name}'님과 겹칩니다.\n(기간: ${r.startDate}~${r.endDate})`;
                }
            }
        }
    }

    return null; // 겹치는거 없음 (통과)
}

function openGroupEdit(jsonStr) {
    const data = JSON.parse(decodeURIComponent(jsonStr));
    const ids = data.details.map(d => d.id); 

    window.cancelTarget = {
        ids: ids, 
        coll: data.collection,
        id: ids[0],
        isRecur: (data.collection === 'recurring') // 정기 예약 여부 플래그
    };

    const modalTitle = document.querySelector('#modalCancel .modal-head');
    modalTitle.innerText = `예약 정보 수정 (${ids.length}건)`;
    
    document.getElementById('dtInfo').value = data.name;
    document.getElementById('dtContact').value = data.phone;
    document.getElementById('dtInfo').dataset.memberUid = data.uid || data.ownerId || '';
    
    // 입력창 활성화
    document.getElementById('dtInfo').readOnly = false;
    document.getElementById('dtInfo').style.background = "#fff";
    document.getElementById('dtContact').readOnly = false;
    document.getElementById('dtContact').style.background = "#fff";

    // [추가] 정기 예약일 때만 추가 입력창 표시
    const recurArea = document.getElementById('editRecurArea');
    if (data.collection === 'recurring') {
        recurArea.style.display = 'block';
        // 전달받은 데이터로 초기값 세팅
        document.getElementById('editStart').value = data.startDate || "";
        document.getElementById('editEnd').value = data.endDate || "";
        document.getElementById('editTime').value = data.time || "";
        document.getElementById('editCourt').value = data.court || "";
    } else {
        recurArea.style.display = 'none';
    }

    document.getElementById('btnEditBook').style.display = 'block';
    document.getElementById('adminApproveBtns').style.display = 'none';
    document.getElementById('cancelBtnGroup').style.display = 'none';
    
    document.getElementById('modalCancel').classList.remove('member-cancel-layout');
    openModal('modalCancel');
}

async function updateRecurFee(docId) {
    const input = document.getElementById(`fee-${docId}`);
    const newFee = parseInt(input.value);

    if (isNaN(newFee)) return alert("금액을 숫자로 입력해주세요.");

    if (!confirm(`이 정기 예약의 월 이용료를 ${newFee.toLocaleString()}원으로 설정하시겠습니까?`)) return;

    try {
        if (typeof recoveryBackupCollectionIds === 'function') {
            await recoveryBackupCollectionIds('recurring', [docId], '정기예약 월 이용료 수정 전', 'RECURRING_FEE_EDIT');
        }
        await db.collection("recurring").doc(docId).update({ monthlyFee: newFee });
        _invalidateRecurringCache(currentCenter); // 고정예약 수정 → recurring 캐시 무효화
        alert("저장되었습니다. 통계가 다시 계산됩니다.");
        loadMonthlyStats();
        closeModal('modalStatsDetail');
    } catch(err) {
        alert("오류 발생: " + err.message);
    }
}

async function updateRecurFeeByName(name, docIdsStr) {
    const input = document.getElementById(`fee-${name}`);
    const newFee = parseInt(input.value);

    if (isNaN(newFee)) return alert("금액을 숫자로 입력해주세요.");
    
    // 쉼표로 구분된 문자열을 배열로 변환
    const docIds = docIdsStr.split(',');

    if (!confirm(`${name}님의 모든 정기 예약 월 이용료를 ${newFee.toLocaleString()}원으로 설정하시겠습니까?\n(${docIds.length}개 예약 일괄 적용)`)) return;

    try {
        if (typeof recoveryBackupCollectionIds === 'function') {
            await recoveryBackupCollectionIds('recurring', docIds, `${name} 정기예약 월 이용료 일괄수정 전`, 'RECURRING_FEE_EDIT');
        }
        const batch = db.batch();
        
        // 같은 이름의 모든 정기 예약에 동일한 월 이용료 적용
        docIds.forEach(docId => {
            const ref = db.collection("recurring").doc(docId);
            batch.update(ref, { monthlyFee: newFee });
        });
        
        await batch.commit();
        _invalidateRecurringCache(currentCenter); // 고정예약 수정 → recurring 캐시 무효화
        
        alert("저장되었습니다. 통계가 다시 계산됩니다.");
        loadMonthlyStats();
        closeModal('modalStatsDetail');
        
    } catch (err) {
        console.error('저장 오류:', err);
        alert("오류 발생: " + err.message);
    }
}

function deleteFromStats(id) {
    if(!confirm("정말 이 내역을 삭제하시겠습니까?\n(매출 통계에서도 제외됩니다)")) return;

    window.__RECOVERY_LABEL__ = '매출 통계에서 예약 1건 삭제 전';
    deleteReservationsWithLocksByIds([id]).then(() => {
        alert('삭제되었습니다.');
        loadMonthlyStats().then(() => {
            if(document.getElementById('modalStatsDetail').style.display === 'flex') {
                openStatsDetail('general');
            }
        });
    }).catch(err => alert("삭제 실패: " + err.message))
      .finally(() => { window.__RECOVERY_LABEL__ = ''; });
}


/* =========================================================
 * 2026-09-22 관리자 예약자 빠른 선택 / 현황판 추가대관
 * - 이름 일부 입력 → 가입회원 검색 → 선택 시 전화번호/UID 자동 입력
 * - 현황판 예약 클릭 → 추가대관 → 기존 예약자 정보를 다음 예약창에 승계
 * ========================================================= */
(function(){
    const state = { timers: new WeakMap() };
    const esc = v => String(v ?? '').replace(/[&<>\"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',"'":'&#039;'}[m]));
    const normPhone = v => String(v || '').replace(/[^0-9]/g, '');
    const normName = v => String(v || '').trim().replace(/\\s+/g, ' ');
    const phoneView = v => {
        const d = normPhone(v);
        if(d.length === 11) return `${d.slice(0,3)}-${d.slice(3,7)}-${d.slice(7)}`;
        if(d.length === 10) return `${d.slice(0,3)}-${d.slice(3,6)}-${d.slice(6)}`;
        return String(v || '');
    };

    function dedupeMemberRows(rows){
        // 동일 회원 문서가 중복 생성되어 있어도 관리자 검색 목록에는 한 번만 표시한다.
        // 이름+정규화 전화번호가 같으면 같은 후보로 보고, 승인/시민인증 정보가 있는 문서를 우선한다.
        const map = new Map();
        for(const u of (rows || [])){
            const key = `${normName(u.name).toLowerCase()}|${normPhone(u.phone)}`;
            // 전화번호가 없는 회원은 UID까지 포함해 서로 다른 문서를 임의로 합치지 않는다.
            const safeKey = normPhone(u.phone) ? key : `${key}|${u.uid || ''}`;
            const prev = map.get(safeKey);
            if(!prev){ map.set(safeKey, u); continue; }
            const score = x => (x?.isCitizen === true ? 4 : 0) + (x?.approvedAt ? 2 : 0) + (x?.email ? 1 : 0);
            if(score(u) > score(prev)) map.set(safeKey, u);
        }
        return [...map.values()];
    }

    async function searchMembers(term){
        term = normName(term);
        if(!term || typeof db === 'undefined') return [];
        try {
            const snap = await db.collection('users').orderBy('name').startAt(term).endAt(term + '\\uf8ff').limit(20).get();
            return dedupeMemberRows(snap.docs.map(d => ({uid:d.id, ...(d.data()||{})}))).slice(0,8);
        } catch(e) {
            console.warn('회원 이름 검색 실패:', e);
            try {
                const snap = await db.collection('users').where('name','==',term).limit(20).get();
                return dedupeMemberRows(snap.docs.map(d => ({uid:d.id, ...(d.data()||{})}))).slice(0,8);
            } catch(_) { return []; }
        }
    }

    window.resolveAdminMemberByNamePhone = async function(name, phone){
        const targetName = normName(name), targetPhone = normPhone(phone);
        if(!targetName || !targetPhone) return null;
        const list = await searchMembers(targetName);
        return list.find(u => normName(u.name) === targetName && normPhone(u.phone) === targetPhone) || null;
    };

    function ensureSuggestBox(input){
        const id = input.id + '_memberSuggest';
        let box = document.getElementById(id);
        if(box) return box;
        const wrap = input.parentElement;
        if(getComputedStyle(wrap).position === 'static') wrap.style.position = 'relative';
        box = document.createElement('div');
        box.id = id;
        box.style.cssText = 'display:none;position:absolute;left:0;right:0;top:100%;z-index:10050;background:#fff;border:1px solid #cbd5e1;border-radius:8px;box-shadow:0 8px 24px rgba(15,23,42,.18);max-height:240px;overflow:auto;margin-top:3px;';
        wrap.appendChild(box);
        return box;
    }

    function bindMemberSearch(nameInput, phoneInput){
        if(!nameInput || !phoneInput || nameInput.dataset.memberSearchBound === '1') return;
        nameInput.dataset.memberSearchBound = '1';
        const box = ensureSuggestBox(nameInput);
        const hide = () => setTimeout(() => { box.style.display='none'; }, 160);
        nameInput.addEventListener('blur', hide);
        nameInput.addEventListener('input', () => {
            nameInput.dataset.memberUid = '';
            clearTimeout(state.timers.get(nameInput));
            const term = nameInput.value.trim();
            if(!term){ box.style.display='none'; return; }
            const timer = setTimeout(async () => {
                const rows = await searchMembers(term);
                const directBtn = `<button type="button" data-direct="1" style="display:block;width:100%;border:0;border-top:1px solid #dbeafe;background:#eff6ff;text-align:left;padding:10px;cursor:pointer;color:#1d4ed8;font-weight:800;">➕ ${esc(term)} · 신규 예약자로 사용 <span style="font-weight:500;font-size:.76rem;color:#64748b;">(전화번호 선택)</span></button>`;
                if(!rows.length){
                    box.innerHTML = `<div style="padding:8px 10px;color:#94a3b8;font-size:.78rem;">가입회원 검색 결과가 없습니다.</div>${directBtn}`;
                } else {
                    box.innerHTML = rows.map((u,i) => `<button type="button" data-i="${i}" style="display:block;width:100%;border:0;border-bottom:1px solid #f1f5f9;background:#fff;text-align:left;padding:9px 10px;cursor:pointer;"><b>${esc(u.name||'')}</b> <span style="color:#64748b;font-size:.8rem;">${esc(phoneView(u.phone))}</span></button>`).join('') + directBtn;
                }
                box.style.display='block';
                box.querySelectorAll('button[data-i]').forEach(btn => btn.addEventListener('mousedown', ev => {
                    ev.preventDefault();
                    const u = rows[Number(btn.dataset.i)];
                    nameInput.value = u.name || '';
                    phoneInput.value = phoneView(u.phone);
                    nameInput.dataset.memberUid = u.uid || '';
                    box.style.display='none';
                    nameInput.dispatchEvent(new Event('change',{bubbles:true}));
                    phoneInput.dispatchEvent(new Event('change',{bubbles:true}));
                }));
                const direct = box.querySelector('button[data-direct]');
                if(direct) direct.addEventListener('mousedown', ev => {
                    ev.preventDefault();
                    nameInput.value = term;
                    nameInput.dataset.memberUid = '';
                    // 다른 회원의 번호가 잘못 따라가는 것을 막기 위해 신규 예약자는 전화번호를 비워 둔다.
                    phoneInput.value = '';
                    box.style.display='none';
                    nameInput.dispatchEvent(new Event('change',{bubbles:true}));
                    phoneInput.dispatchEvent(new Event('change',{bubbles:true}));
                });
            }, 180);
            state.timers.set(nameInput, timer);
        });
    }

    function ensureAdditionalButton(){
        if(!isAdmin) return;
        const editBtn = document.getElementById('btnEditBook');
        if(!editBtn || document.getElementById('btnAdminAdditionalBooking')) return;
        const btn = document.createElement('button');
        btn.id='btnAdminAdditionalBooking';
        btn.type='button';
        btn.className='btn-full';
        btn.style.cssText='display:none;margin-bottom:10px;background:#0f766e;color:#fff;border:none;';
        btn.textContent='➕ 이 예약자로 추가대관';
        btn.onclick = window.startAdminAdditionalBooking;
        editBtn.insertAdjacentElement('afterend',btn);
    }

    window.prepareAdminReservationMemberTools = function(mode){
        if(!isAdmin) return;
        if(mode === 'edit'){
            bindMemberSearch(document.getElementById('dtInfo'), document.getElementById('dtContact'));
            ensureAdditionalButton();
            const b=document.getElementById('btnAdminAdditionalBooking'); if(b) b.style.display='block';
        } else {
            bindMemberSearch(document.getElementById('bkName'), document.getElementById('bkPhone'));
        }
    };

    window.startAdminAdditionalBooking = function(){
        if(!isAdmin) return;
        const name = (document.getElementById('dtInfo')?.value || '').trim();
        const phone = (document.getElementById('dtContact')?.value || '').trim();
        const uid = document.getElementById('dtInfo')?.dataset.memberUid || window.cancelTarget?.uid || window.cancelTarget?.ownerId || '';
        if(!name) return alert('예약자 이름이 필요합니다.');
        window.__adminAdditionalBookingPreset = {name, phone, uid};
        try { closeModal('modalCancel'); } catch(_) {}
        if(Array.isArray(window.selected)) window.selected.length = 0;
        else if(typeof selected !== 'undefined' && Array.isArray(selected)) selected.length = 0;
        if(typeof updateSelectionUI === 'function') try{ updateSelectionUI(); }catch(_){}
        alert(`${name}님의 추가대관 모드입니다.\
빈 코트/시간을 선택한 뒤 [예약하기]를 누르세요.\
전화번호가 있으면 자동 승계되며, 없어도 예약할 수 있습니다.`);
    };

    document.addEventListener('DOMContentLoaded', () => { ensureAdditionalButton(); });
})();

/* 관리자 예약현황: 알림 보관과 별개인 입금 확인 요청 목록 (읽기 전용). */
if(typeof document!=='undefined')document.addEventListener('DOMContentLoaded',()=>{
    const $=id=>document.getElementById(id);
    const listView=$('view-list'),pendingButton=$('btnListPend');
    if(!listView||!pendingButton||typeof auth==='undefined')return;
    const dlg=document.createElement('dialog');
    if(typeof dlg.showModal!=='function')return;
    const action=document.createElement('button');
    action.id='adminDepositReviewOpen';
    action.type='button';
    action.className='btn-sm bg-blue';
    action.textContent='입금 확인 요청';
    action.hidden=true;
    pendingButton.after(action);
    dlg.id='adminDepositReviewDialog';
    dlg.setAttribute('aria-labelledby','adminDepositReviewTitle');
    dlg.style.cssText='width:min(560px,calc(100% - 28px));max-height:84dvh;padding:16px;border:1px solid var(--court-line,#d7e1f0);border-radius:16px;background:var(--court-panel,#fff);color:var(--court-ink,#172238);overflow:auto;box-sizing:border-box';
    const title=document.createElement('h2');
    title.id='adminDepositReviewTitle';
    title.textContent='담당 구장 입금 확인 요청';
    title.style.cssText='margin:0 0 7px;font-size:18px';
    const intro=document.createElement('p');
    intro.textContent='회원이 입금 완료를 알린 가예약이에요. 실제 계좌 내역을 확인한 뒤 승인하세요.';
    intro.style.cssText='margin:0 0 12px;font-size:13px;line-height:1.5';
    const status=document.createElement('p');
    status.setAttribute('role','status');
    status.style.cssText='margin:8px 0;font-size:13px;line-height:1.5';
    const list=document.createElement('div');
    const refresh=document.createElement('button');
    refresh.type='button';refresh.className='btn-sm bg-blue';refresh.textContent='목록 새로고침';
    const close=document.createElement('button');
    close.type='button';close.className='btn-sm bg-gray';close.textContent='닫기';
    const controls=document.createElement('div');
    controls.style.cssText='display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap';
    controls.append(refresh,close);
    dlg.append(title,intro,controls,status,list);
    document.body.append(dlg);
    close.onclick=()=>dlg.close();
    const when=new Intl.DateTimeFormat('ko-KR',{timeZone:'Asia/Seoul',month:'long',day:'numeric',hour:'numeric',minute:'2-digit'});
    const {origin}=window.location;
    const allowed=()=>APP_ENV.mode==='production'&&origin==='https://tenniskj-app.pages.dev'&&isAdmin===true&&
        !!auth.currentUser?.uid&&currentUser?.uid===auth.currentUser.uid&&listView.classList.contains('active');
    let sequence=0;
    function sync(){
        action.hidden=!allowed();
        if(!allowed()&&dlg.open)dlg.close();
    }
    async function request(name,data={}){
        const user=auth.currentUser;
        if(!allowed())throw Error('관리자 계정에서만 이용할 수 있어요.');
        const token=await user.getIdToken();
        if(!allowed()||auth.currentUser?.uid!==user.uid)throw Error('로그인 상태가 바뀌었어요.');
        const controller=typeof AbortController==='function'?new AbortController():null;
        const timer=controller?setTimeout(()=>controller.abort(),12000):null;
        try{
            const response=await fetch('https://asia-northeast3-tenniskj.cloudfunctions.net/bookingPushSettings',{
                method:'POST',cache:'no-store',...(controller?{signal:controller.signal}:{}),
                headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},
                body:JSON.stringify({data:{action:name,...data}})
            });
            const body=await response.json();
            if(!response.ok||body.error)throw Error(body.error?.message||'입금 확인 목록을 불러오지 못했어요.');
            return body.result;
        }finally{if(timer!==null)clearTimeout(timer);}
    }
    const errorMessage=e=>e?.name==='AbortError'?'응답이 늦어졌어요. 목록 새로고침으로 다시 시도해 주세요.':
        '입금 확인 목록을 불러오지 못했어요. 목록 새로고침으로 다시 시도해 주세요.';
    async function load(message=''){
        const uid=auth.currentUser?.uid, id=++sequence;
        const current=()=>id===sequence&&uid===auth.currentUser?.uid&&allowed()&&dlg.open;
        if(!current())return;
        list.replaceChildren();
        status.textContent='입금 확인 요청을 불러오는 중…';
        refresh.disabled=true;
        try{
            const result=await request('depositReviewQueue');
            if(!current())return;
            const entries=Array.isArray(result?.entries)?result.entries:[];
            status.textContent=[message,entries.length?'승인 기한이 가까운 순 · '+entries.length+'건':'현재 확인할 입금 요청이 없어요.',
                result?.truncated?'한 번에 확인할 수 있는 범위를 넘었어요. 처리한 뒤 목록을 새로고침해 주세요.':''].filter(Boolean).join(' ');
            for(const item of entries){
                const card=document.createElement('article');
                card.style.cssText='padding:11px;margin:0 0 8px;border:1px solid var(--court-line,#d7e1f0);border-radius:10px;overflow-wrap:anywhere';
                const name=document.createElement('strong');
                name.textContent=(item.name||'예약자')+' · '+item.date;
                const slots=document.createElement('p');
                slots.style.cssText='margin:5px 0;font-size:13px;line-height:1.45';
                slots.textContent=formatCourtTimeSummary(item.slots)||'예약 시간은 승인 화면에서 확인하세요.';
                const deadline=document.createElement('p');
                deadline.style.cssText='margin:5px 0 9px;font-size:13px;font-weight:700';
                const timing=item.deadline<=Date.now()?' · 기한 지남':'까지';
                deadline.textContent=Number.isFinite(item.deadline)?'승인 기한: '+when.format(item.deadline)+timing:'자동취소 기한 표시 없음';
                const reported=document.createElement('p');
                reported.style.cssText='margin:5px 0 9px;font-size:12px';
                reported.textContent=Number.isFinite(item.reportedAt)?'회원이 알린 시각: '+when.format(item.reportedAt):'';
                const open=document.createElement('button');
                open.type='button';open.className='btn-sm bg-blue';open.textContent='예약 확인 · 승인';
                open.onclick=async()=>{
                    if(!current()||open.disabled)return;
                    open.disabled=true;status.textContent='가예약의 현재 상태를 확인하는 중…';
                    try{
                        const {anchor,requestId,seconds,nanos}=item;
                        const result=await request('depositReviewApproval',{anchor,requestId,seconds,nanos});
                        if(!current())return;
                        if(!result?.approval){void load('이미 처리되었거나 예약 상태가 바뀌었어요.');return;}
                        dlg.close();
                        openGroupApprove(encodeURIComponent(JSON.stringify(result.approval)));
                        const hint=$('depositApproverHint');if(hint)hint.hidden=false;
                    }catch(e){if(current())status.textContent=errorMessage(e);}
                    finally{open.disabled=false;}
                };
                card.append(name,slots,deadline,reported,open);
                list.append(card);
            }
        }catch(e){if(current())status.textContent=errorMessage(e);}
        finally{if(current())refresh.disabled=false;}
    }
    action.onclick=()=>{
        if(!allowed())return;
        dlg.showModal();void load();
    };
    refresh.onclick=()=>void load();
    dlg.addEventListener('close',()=>{if(!dlg.open){sequence++;list.replaceChildren();}});
    auth.onAuthStateChanged(()=>{if(dlg.open)dlg.close();sync();});
    new MutationObserver(sync).observe(listView,{attributes:true,attributeFilter:['class']});
    sync();
});
