/*
 * 국제 테니스장 예약 앱 - Step 7 Reservation UI
 * 예약판/코트 그리드 화면 함수만 분리했습니다.
 * 예약 저장(saveBook), 결제(doPay), Firestore 쓰기 로직은 index.dev.html에 남겨두었습니다.
 */

/* CONFIRMED_VENUE_MAPS_START: confirmed court geography, separate from authentication/configuration. */
const CONFIRMED_VENUE_MAPS = {
  "국제": {"pos":{"1":[77.36111,62.34375,16.25,13.88889],"2":[57.5,62.34375,16.25,13.61111],"3":[77.08333,36.5625,15.78125,14.02778],"4":[57.22222,36.5625,15.78125,13.75],"5":[27.22222,62.34375,16.25,13.88889],"6":[7.08333,62.34375,16.25,14.02778],"7":[27.36111,36.5625,15.78125,13.75],"8":[7.36111,36.5625,15.78125,13.88889]}},
  "능동": {"img":"assets/neungdong-map.svg?v=court-numbers-20261224"},
  "동부": {
    "img": "assets/dongbu-map.svg?v=court-20261224",
    "pos": {
      "1": [
        42.5,
        78.3333,
        12.2222,
        29.375
      ],
      "2": [
        42.5,
        64.1111,
        12.2222,
        29.375
      ],
      "3": [
        42.5,
        49.8889,
        12.2222,
        29.375
      ],
      "4": [
        42.5,
        35.6667,
        12.2222,
        29.375
      ],
      "5": [
        42.5,
        21.4444,
        12.2222,
        29.375
      ],
      "6": [
        42.5,
        7.2222,
        12.2222,
        29.375
      ],
      "7": [
        16.25,
        22.2222,
        20,
        13.75
      ]
    }
  },
  "원도심": {
    "img": "assets/oldtown-map.svg?v=court-20261224",
    "pos": {
      "1": [
        51.875,
        43.3333,
        21.1111,
        21.875
      ],
      "2": [
        23.75,
        43.3333,
        21.1111,
        21.875
      ],
      "3": [
        51.875,
        15.5556,
        21.1111,
        21.875
      ],
      "4": [
        23.75,
        15.5556,
        21.1111,
        21.875
      ]
    }
  }
};
if(typeof CENTERS==="object"&&CENTERS)for(const [venue,map] of Object.entries(CONFIRMED_VENUE_MAPS))if(CENTERS[venue])Object.assign(CENTERS[venue],map);
/* CONFIRMED_VENUE_MAPS_END */

// Preview visibility is separate from reservation-management permissions.
// An authenticated administrator may inspect all known venues without
// changing the public-opening flags or gaining new write permission.
function canPreviewCenter(id,administrator) {
    return Object.prototype.hasOwnProperty.call(CENTERS,id)&&(administrator===true||canSelectCenter(id,false));
}
function venuePreviewReadOnly() {
    return typeof isAdmin!=='undefined'&&isAdmin===true&&typeof canManageVenue==='function'&&!canManageVenue(currentCenter);
}
function syncVenuePreviewAccess() {
    const readonly=venuePreviewReadOnly();
    document.body?.classList?.toggle('venue-preview-readonly',readonly);
    const hint=document.getElementById('venuePreviewReadOnlyHint');
    if(hint)hint.hidden=!readonly;
    if(readonly){
        if(typeof isBatchMode!=='undefined')isBatchMode=false;
        if(typeof deleteQueue!=='undefined')deleteQueue=[];
        const toggle=document.getElementById('chkBatchDel');if(toggle)toggle.checked=false;
        const btn=document.getElementById('btnMainBook');if(btn)btn.disabled=true;
        if(document.getElementById('view-list')?.classList?.contains('active')&&typeof goTab==='function')goTab('res');
        const list=document.getElementById('allResList');if(list)list.replaceChildren();
    }
}
// Preference is isolated by account on this browser. A temporarily unavailable
// favorite never exposes a closed venue or another administrator's venue.
let venuePreferenceScope = null;
let venuePreferenceApplied = false;
function currentVenuePreferenceKey() {
    return 'tenniskj.favoriteVenue.v1:' + (typeof currentUser !== 'undefined' && currentUser?.uid ? currentUser.uid : 'guest');
}
function readFavoriteVenue() {
    try { return localStorage.getItem(currentVenuePreferenceKey()) || ''; } catch (_) { return ''; }
}
function resolveVenueSelection(available, previous) {
    const scope = currentVenuePreferenceKey();
    if (scope !== venuePreferenceScope) { venuePreferenceScope=scope; venuePreferenceApplied=false; }
    const favorite=readFavoriteVenue();
    if (!venuePreferenceApplied && available.includes(favorite)) {
        venuePreferenceApplied=true;
        return favorite;
    }
    return available.includes(previous) ? previous : (available[0] || '');
}
function setFavoriteVenue() {
    if (!canPreviewCenter(currentCenter,isAdmin)) return;
    try {
        if (readFavoriteVenue() === currentCenter) localStorage.removeItem(currentVenuePreferenceKey());
        else localStorage.setItem(currentVenuePreferenceKey(),currentCenter);
        venuePreferenceApplied=true;
        renderVenueButtons();
    } catch (_) { alert('이 기기에 기본 구장을 저장할 수 없습니다.'); }
}
function renderVenueButtons() {
    const list=document.getElementById('venueButtons');
    if(!list || typeof list.replaceChildren!=='function') return;
    const favorite=readFavoriteVenue();
    const available=Object.keys(CENTERS).filter(id=>canPreviewCenter(id,isAdmin));
    const labels={'국제':'국제','능동':'능동','동부':'동부','원도심':'원도심'};
    list.replaceChildren(...available.map(id=>{
        const btn=document.createElement('button');btn.type='button';btn.dataset.venue=id;
        btn.setAttribute('aria-pressed',String(id===currentCenter));
        btn.setAttribute('aria-label',CENTERS[id].name+' '+CENTERS[id].courts+'면'+(id===currentCenter?' 선택됨':'')+(id===favorite?' 기본 구장':'')+(!isPublicCenter(id)?' 비공개':'')+(isAdmin&&typeof canManageVenue==='function'&&!canManageVenue(id)?' 조회 전용':''));
        btn.textContent=(id===currentCenter?'✓ ':'')+(labels[id]||id)+(id===favorite?' ★':'');
        const meta=document.createElement('small');const closed=!isPublicCenter(id);meta.textContent=closed?'🔒':CENTERS[id].courts+'면';if(closed)meta.className='venue-closed-mark';meta.setAttribute('aria-hidden','true');btn.append(meta);
        btn.onclick=()=>{if(!canPreviewCenter(id,isAdmin))return;venuePreferenceApplied=true;if(currentCenter!==id){document.getElementById('centerSel').value=id;changeCenter();}};
        return btn;
    }));
    const status=document.getElementById('venueFavoriteStatus');
    const action=document.getElementById('btnFavoriteVenue');
    if(status)status.textContent=available.includes(favorite)?'★ 기본: '+favorite+' (이 기기)':favorite?'기본 구장을 현재 이용할 수 없습니다.':'자주 쓰는 구장을 기본으로 저장하세요.';
    if(action){const active=favorite===currentCenter;action.disabled=!available.includes(currentCenter);action.textContent=active?'★ 기본':'☆ 기본';action.setAttribute('aria-pressed',String(active));const label=active?currentCenter+' 기본 구장 해제':currentCenter+' 기본 구장 설정';action.title=label;action.setAttribute('aria-label',label);}
}
function changeCenter() {
    const requestedCenter = document.getElementById('centerSel').value;
    currentCenter = canPreviewCenter(requestedCenter, isAdmin) ? requestedCenter :
        (Object.keys(CENTERS).find(id => canPreviewCenter(id, isAdmin)) || '국제');
    document.getElementById('centerSel').value = currentCenter;
    renderVenueButtons();
    syncVenuePreviewAccess();
    stopMemberCancelSelection();
    // Never carry a time/court selection into a different venue.
    selected = [];
    document.getElementById('selCnt').innerText = '0';
    document.getElementById('btnMainBook').disabled = true;
    updateSelectionSummary();
    updateBookingContext();
    if(typeof syncVenuePaymentDisplay==='function')syncVenuePaymentDisplay();
    loadWeeklyWeather();

    // 1. 그리드 다시 그리기
    drawGrid();

    // 2. 데이터 다시 불러오기
    loadDB();

    // 3. 리스트 뷰 갱신
    if(document.getElementById('view-list').classList.contains('active')) {
        loadAllRes('general');
    }

    if(typeof renderVenueAdminTools==="function")renderVenueAdminTools(true);
}

function drawGrid() {
    const tbl = document.getElementById('schTable');
    let h = `<div class="corner">코트</div>`;

    for(let t=6; t<22; t++) {
        h += `<div class="cell head-time">${String(t).padStart(2,'0')}~${String(t+1).padStart(2,'0')}</div>`;
    }

    const maxCourts = CENTERS[currentCenter].courts;

    for(let c=1; c <= maxCourts; c++) {
        h += `<div class="cell head-court" id="row-head-${c}" onclick="showMap(${c})" title="배치도 보기">${c}코트 <svg class="ui-icon court-location-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 4 4"/></svg></div>`;

        for(let t=6; t<22; t++) {
            h += `<div class="cell data-cell row-cell-${c}" id="c-${c}-${t}" data-c="${c}" data-t="${t}"></div>`;
        }
    }

    tbl.innerHTML = h;
    adminBatchGridScope = "";
    syncAdminBatchScope();
    updateAdminBatchButton();
    updateBookingContext();

    // [중요] 클릭 감지기를 여기서 중복 없이 한 번만 설정합니다.
    const gridArea = document.getElementById('gridArea');
    gridArea.removeEventListener('click', onCellClick);
    gridArea.addEventListener('click', onCellClick);
    bindMemberCancelHold(gridArea);
}

async function refreshTodayMyReservationCard(forceDateSync = false, preloadedReservations = null) {
    try {
        if (Array.isArray(forceDateSync) && preloadedReservations === null) {
            preloadedReservations = forceDateSync;
            forceDateSync = false;
        }

        if (!currentUser || isAdmin || !currentUser.phone) {
            const card = document.getElementById('myReservationCard');
            if (card) card.style.display = 'none';
            return;
        }

        const dateInput = document.getElementById('hiddenDate');
        let currentDate = dateInput ? dateInput.value : '';
        if (!currentDate || forceDateSync) {
            const now = new Date();
            currentDate = now.toISOString().split('T')[0];
            if (dateInput && !dateInput.value) dateInput.value = currentDate;
        }

        let items = [];
        if (Array.isArray(preloadedReservations)) {
            items = preloadedReservations
                .filter(d => String(d.date || '') === currentDate)
                .filter(d => String(d.center || '') === String(currentCenter))
                .filter(d => String(d.phone || '') === String(currentUser.phone))
                .filter(d => ['PENDING', 'BOOKED', 'BLOCKED'].includes(d.status))
                .map(d => ({ court: d.court, time: d.time, status: d.status, name: d.name || '예약' }));
        } else {
            const snap = await db.collection('reservations')
                .where('date', '==', currentDate)
                .where('center', '==', currentCenter)
                .where('phone', '==', currentUser.phone)
                .get();

            snap.forEach(doc => {
                const d = doc.data() || {};
                if (!['PENDING', 'BOOKED', 'BLOCKED'].includes(d.status)) return;
                items.push({ court: d.court, time: d.time, status: d.status, name: d.name || '예약' });
            });
        }

        const card = document.getElementById('myReservationCard');
        const listContainer = document.getElementById('myReservationList');
        if (!card || !listContainer) return;

        if (!items.length) {
            card.style.display = 'none';
            return;
        }

        items.sort((a, b) => (a.time - b.time) || (a.court - b.court));
        listContainer.innerHTML = items.map(res => {
            const timeStr = `${String(res.time).padStart(2,'0')}시`;
            return `<span onclick="scrollToReservation(${res.court}, ${res.time})" style="background: rgba(255,255,255,0.9); padding: 4px 10px; border-radius: 16px; font-size: 0.8rem; color: #92400e; cursor: pointer; border: 1px solid rgba(146,64,14,0.2);">${res.court}코트 ${timeStr}</span>`;
        }).join('');

        card.style.display = 'block';
    } catch (err) {
        console.error('오늘 내 예약 카드 로딩 실패:', err);
    }
}

/* [2026-09-22] 관리자 대리예약 본인 판별 공통 함수
 * UID가 없는 관리자 대리예약도 로그인 회원의 이름+전화번호가 모두 같으면 본인 예약으로 처리합니다.
 * 전화번호의 하이픈/공백 차이는 무시합니다.
 */
function _reservationUiNormPhone(v) { return String(v || '').replace(/[^0-9]/g, ''); }
function _reservationUiNormName(v) { return String(v || '').trim().replace(/\s+/g, ' '); }
function _reservationUiIsMine(name, phone) {
    if (!currentUser || isAdmin) return false;
    const samePhone = _reservationUiNormPhone(phone) &&
        _reservationUiNormPhone(phone) === _reservationUiNormPhone(currentUser.phone);
    const sameName = _reservationUiNormName(name) &&
        _reservationUiNormName(name) === _reservationUiNormName(currentUser.name);
    return samePhone && sameName;
}
function _reservationUiCellIsMine(cell) {
    return !!cell && _reservationUiIsMine(cell.dataset.info, cell.dataset.ph);
}

function updateMyReservations() {
    // 관리자이거나 로그인 안 했으면 카드 숨김
    if (!currentUser || isAdmin) {
        document.getElementById('myReservationCard').style.display = 'none';
        return;
    }

    const currentDate = document.getElementById('hiddenDate').value;
    const myPhone = currentUser.phone;
    const maxCourts = CENTERS[currentCenter].courts;

    let myReservations = [];

    // 모든 셀을 순회하며 내 예약 찾기
    for (let t = 6; t < 22; t++) {
        for (let c = 1; c <= maxCourts; c++) {
            const cell = document.getElementById(`c-${c}-${t}`);
            if (!cell) continue;

            // 내 예약인지 확인
            if (_reservationUiCellIsMine(cell)) {
                const isBooked = cell.classList.contains('booked') ||
                               cell.classList.contains('fixed') ||
                               cell.classList.contains('pending');

                if (isBooked) {
                    myReservations.push({
                        court: c,
                        time: t,
                        name: cell.dataset.info || '예약',
                        status: cell.dataset.status
                    });

                    // ▼▼▼ [개선] 내 예약 셀에 노란색 배경 + 테두리 ▼▼▼
                    cell.style.background = 'linear-gradient(135deg, #fef3c7 0%, #fde68a 100%)';
                    cell.style.boxShadow = '0 0 0 3px #fbbf24, 0 4px 12px rgba(251, 191, 36, 0.3)';
                    cell.style.transform = 'scale(1.02)';
                    cell.style.zIndex = '5';

                    // orb 스타일도 변경
                    const orb = cell.querySelector('.orb');
                    if (orb) {
                        orb.style.background = '#fbbf24';
                        orb.style.color = '#78350f';
                        orb.style.fontWeight = '800';
                    }
                    // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲
                }
            }
        }
    }

    const card = document.getElementById('myReservationCard');
    const listContainer = document.getElementById('myReservationList');

    if (myReservations.length === 0) {
        card.style.display = 'none';
        return;
    }

    // 시간순 정렬
    myReservations.sort((a, b) => a.time - b.time || a.court - b.court);

    // UI 업데이트
    listContainer.innerHTML = myReservations.map(res => {
        const timeStr = `${String(res.time).padStart(2,'0')}시`;
        return `<span onclick="scrollToReservation(${res.court}, ${res.time})" style="background: rgba(255,255,255,0.9); padding: 4px 10px; border-radius: 16px; font-size: 0.8rem; color: #92400e; cursor: pointer; border: 1px solid rgba(146,64,14,0.2);">${res.court}코트 ${timeStr}</span>`;
    }).join('');

    card.style.display = 'block';
}

function scrollToReservation(court, time) {
    const cell = document.getElementById(`c-${court}-${time}`);
    if (cell) {
        cell.scrollIntoView({ behavior: 'smooth', block: 'center' });
        // 깜빡임 효과
        cell.style.animation = 'pulse 0.5s ease-in-out 2';
        setTimeout(() => {
            cell.style.animation = '';
        }, 1000);
    }
}

function scrollToMyFirstReservation() {
    if (!currentUser) return;

    const myPhone = currentUser.phone;
    const maxCourts = CENTERS[currentCenter].courts;

    // 시간순으로 첫 번째 예약 찾기
    for (let t = 6; t < 22; t++) {
        for (let c = 1; c <= maxCourts; c++) {
            const cell = document.getElementById(`c-${c}-${t}`);
            if (cell && cell.dataset.ph === myPhone) {
                scrollToReservation(c, t);
                return;
            }
        }
    }
}

function shareMyReservation(method) {
    if (!currentUser) {
        alert('로그인이 필요합니다.');
        return;
    }

    const currentDate = document.getElementById('hiddenDate').value;
    const myPhone = currentUser.phone;
    const maxCourts = CENTERS[currentCenter].courts;

    let myReservations = [];

    // 내 예약 정보 수집
    for (let t = 6; t < 22; t++) {
        for (let c = 1; c <= maxCourts; c++) {
            const cell = document.getElementById(`c-${c}-${t}`);
            if (!cell) continue;

            if (cell.dataset.ph === myPhone) {
                const isBooked = cell.classList.contains('booked') ||
                               cell.classList.contains('fixed') ||
                               cell.classList.contains('pending');

                if (isBooked) {
                    myReservations.push({ court: c, time: t });
                }
            }
        }
    }

    if (myReservations.length === 0) {
        alert('오늘 예약이 없습니다.');
        return;
    }

    // 시간순 정렬
    myReservations.sort((a, b) => a.time - b.time || a.court - b.court);

    // 예약 정보 텍스트 생성
    let reservationText = myReservations.map(res => {
        const timeStr = `${String(res.time).padStart(2,'0')}시`;
        return `${res.court}코트 ${timeStr}`;
    }).join(', ');

    const shareText = `🎾 테니스 코트 예약 완료!\n\n${currentDate}\n${reservationText}\n\n김해시테니스협회`;

    if (method === 'sms') {
        // 문자앱 직접 열기
        if (APP_ENV.isDevelopment) devEffect('sms-mock', `sms:?body=${encodeURIComponent(shareText)}`); else window.location.href = `sms:?body=${encodeURIComponent(shareText)}`;
    } else if (method === 'kakao') {
        if (APP_ENV.isDevelopment) return devEffect('kakao-share-mock', { text: shareText });
        // 카카오톡 직접 공유
        if (typeof Kakao === 'undefined' || !Kakao.isInitialized()) {
            alert('카카오 SDK 오류. 공유 시트로 전환합니다.');
            navigator.share && navigator.share({ title: '테니스 코트 예약', text: shareText });
            return;
        }
        try {
            Kakao.Share.sendDefault({
                objectType: 'text',
                text: shareText,
                link: { mobileWebUrl: window.location.origin, webUrl: window.location.origin }
            });
        } catch(err) {
            alert('카카오톡 공유 실패. 다시 시도해주세요.');
        }
    } else {
        // 공유 시트 (앱 선택)
        if (navigator.share) {
            navigator.share({ title: '테니스 코트 예약', text: shareText })
                .catch(err => { if (err.name !== 'AbortError') copyToClipboard(shareText); });
        } else {
            copyToClipboard(shareText);
        }
    }
}

function copyToClipboard(text) {
    if (navigator.clipboard) {
        navigator.clipboard.writeText(text).then(() => {
            alert('예약 정보가 복사되었습니다!\n카카오톡이나 문자로 붙여넣기 하세요.');
        }).catch(() => {
            fallbackCopy(text);
        });
    } else {
        fallbackCopy(text);
    }
}

function fallbackCopy(text) {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    try {
        document.execCommand('copy');
        alert('예약 정보가 복사되었습니다!\n카카오톡이나 문자로 붙여넣기 하세요.');
    } catch (err) {
        alert('복사 실패. 예약 정보:\n\n' + text);
    }
    document.body.removeChild(textarea);
}

function memberGridSlotStamp(d){
    const at=d.at;
    const stamp=at?.seconds!==undefined?at.seconds+':'+(at.nanoseconds||0):'';
    return JSON.stringify([d.requestId||'',stamp,d.ownerId||d.uid||'']);
}
function asMemberCancellationSlot(id,d,mode,stamp){
    if(!d||d.center!==mode.center||d.date!==mode.date||
        (stamp!==undefined&&memberGridSlotStamp(d)!==stamp)||!['PENDING','BOOKED','FIXED'].includes(d.status))return null;
    const owner=d.ownerId||d.uid;
    if(owner?owner!==mode.uid:!_reservationUiIsMine(d.name,d.phone))return null;
    const hour=Number(d.time), court=Number(d.court);
    if(!Number.isInteger(hour)||hour<0||hour>23||!Number.isInteger(court)||court<1)return null;
    const end=Date.parse(d.date+'T'+String(hour).padStart(2,'0')+':00:00+09:00')+3600000;
    if(!Number.isFinite(end)||end<=Date.now())return null;
    return {id,date:d.date,center:d.center,unitQuoteWon:d.unitQuoteWon,time:hour,court,status:d.status,stamp:memberGridSlotStamp(d)};
}
async function getMemberGridCancelTarget(item,mode){
    const doc=await db.collection('reservations').doc(item.id).get({source:'server'});
    return doc.exists?asMemberCancellationSlot(doc.id,doc.data(),mode,item.stamp):null;
}
async function requestPendingMemberCancellation(targets){
    if(typeof queueBookingCancelNotice==='function')await queueBookingCancelNotice({ids:targets.map(t=>t.id)});
    const msg='[가예약 일괄 취소 요청]\n신청자: '+(currentUser?.name||'회원')+'\n'+buildCancelDetailText(targets);
    await openVenueAdminSms(targets[0]?.center,msg);
}
let memberCancelMode=null;
const memberCancelDate=()=>document.getElementById('hiddenDate').value;
function memberCancelableCell(cell){
    const uid=auth.currentUser?.uid;
    return Boolean(uid&&currentUser?.uid===uid&&!isAdmin&&cell?.dataset.id&&
        cell.dataset.coll==='reservations'&&cell.dataset.memberDate===memberCancelDate()&&
        cell.dataset.memberCenter===currentCenter&&
        (cell.dataset.memberOwner?cell.dataset.memberOwner===uid:_reservationUiCellIsMine(cell))&&
        !cell.classList.contains('past')&&['PENDING','BOOKED','FIXED'].includes(cell.dataset.status));
}
function memberCancelModeCurrent(){
    return memberCancelMode&&memberCancelMode.uid===auth.currentUser?.uid&&
        currentUser?.uid===memberCancelMode.uid&&!isAdmin&&
        memberCancelMode.date===memberCancelDate()&&memberCancelMode.center===currentCenter;
}
function renderMemberCancelSelection(){
    const bar=document.getElementById('memberCancelBar');
    if(!bar)return;
    const active=Boolean(memberCancelModeCurrent());
    bar.hidden=!active;
    if(!active)memberCancelMode=null;
    document.querySelectorAll('.data-cell').forEach(cell=>{
        const eligible=active&&memberCancelableCell(cell);
        const token=eligible&&memberCancelMode.items.get(cell.dataset.id);
        const selected=Boolean(token&&token.stamp===cell.dataset.memberStamp);
        cell.classList.toggle('member-cancel-selected',selected);
        if(eligible){
            cell.setAttribute('role','checkbox');
            cell.setAttribute('aria-checked',String(selected));
            cell.setAttribute('aria-label',cell.dataset.c+'코트 '+cell.dataset.t+'시 내 예약');
            cell.tabIndex=0;
        }else if(cell.getAttribute('role')==='checkbox'){
            for(const attr of ['role','aria-checked','aria-label','tabindex'])cell.removeAttribute(attr);
        }
    });
    document.getElementById('memberCancelCount').textContent=active?memberCancelMode.items.size:0;
    document.getElementById('memberCancelSubmit').disabled=!active||memberCancelMode.busy||memberCancelMode.items.size===0;
}
function stopMemberCancelSelection(){
    if(!memberCancelMode)return;
    memberCancelMode=null;
    renderMemberCancelSelection();
}
function toggleMemberCancelCell(cell){
    if(!memberCancelModeCurrent()||!memberCancelableCell(cell)||memberCancelMode.busy)return;
    const items=memberCancelMode.items, d=cell.dataset;
    if(items.has(d.id))items.delete(d.id);
    else items.set(d.id,{id:d.id,stamp:d.memberStamp});
    renderMemberCancelSelection();
}
function startMemberCancelSelection(cell){
    if(!memberCancelableCell(cell))return false;
    if(!memberCancelModeCurrent()){
        clearBookingSelection();
        memberCancelMode={date:memberCancelDate(),center:currentCenter,uid:auth.currentUser.uid,items:new Map(),busy:false};
    }
    if(!memberCancelMode.items.has(cell.dataset.id))toggleMemberCancelCell(cell);
    return true;
}
let memberCancelPopupSequence=0;
async function loadMemberCancelPopup(target,clickedStamp){
    const uid=auth.currentUser?.uid;
    const mode={uid,center:currentCenter,date:target.date};
    const seq=++memberCancelPopupSequence;
    const root=document.getElementById('memberCancelPopupRows');
    const status=document.getElementById('memberCancelPopupStatus');
    const button=document.getElementById('memberCancelPopupSubmit');
    const live=()=>seq===memberCancelPopupSequence&&uid&&auth.currentUser?.uid===uid&&currentUser?.uid===uid&&
        window.cancelTarget===target&&currentCenter===mode.center&&!isAdmin&&
        document.getElementById('modalCancel').style.display==='flex';
    if(!root||!button||!live())return;
    try{
        const snap=await db.collection('reservations').where('date','==',mode.date).where('center','==',mode.center).get({source:'server'});
        if(!live())return;
        const rows=snap.docs.map(doc=>asMemberCancellationSlot(doc.id,doc.data(),mode)).filter(Boolean)
            .sort((a,b)=>a.court-b.court||a.time-b.time);
        if(!rows.length){status.textContent='이 날짜에 취소 요청할 내 예약이 없어요.';return;}
        const entries=new Map();
        let group=null,previousCourt=null;
        for(const item of rows){
            if(!group||item.court!==previousCourt){
                previousCourt=item.court;
                group=document.createElement('div');
                group.className='member-cancel-court-group';
                const heading=document.createElement('strong');
                heading.textContent=item.court+'코트';
                group.append(heading);root.append(group);
            }
            const label=document.createElement('label');
            label.className='member-cancel-popup-row';
            const check=document.createElement('input');
            check.type='checkbox';
            check.checked=item.id===target.id&&item.stamp===clickedStamp;
            const text=document.createElement('strong');
            const hour=h=>String(h).padStart(2,'0')+':00';
            text.textContent=hour(item.time)+'~'+hour(item.time+1);
            check.setAttribute('aria-label',item.court+'코트 '+text.textContent);
            const badge=document.createElement('small');
            badge.textContent=item.status==='PENDING'?'입금 대기':item.status==='FIXED'?'정기 예약':'예약 확정';
            label.append(check,text,badge);
            group.append(label);entries.set(check,item);
        }
        const selected=()=>[...entries].filter(([check])=>check.checked).map(([,item])=>item);
        const refresh=()=>{
            const chosen=selected();
            const mixed=chosen.some(t=>t.status==='PENDING')&&chosen.some(t=>t.status!=='PENDING');
            button.disabled=!chosen.length||mixed;
            button.textContent=chosen.length?'선택한 '+chosen.length+'건 취소 요청':'선택한 예약 취소 요청';
            status.textContent=mixed?'입금 대기와 확정 예약은 한 종류씩 선택해 주세요.':
                chosen.length?'취소 요청할 시간만 체크해 주세요.':'취소 요청할 시간을 체크해 주세요.';
        };
        root.onchange=refresh;
        button.onclick=async()=>{
            if(!live()||button.disabled)return;
            const chosen=selected();
            button.disabled=true;root.inert=true;
            try{
                await submitCheckedMemberSlots(chosen,mode,live,()=>closeModal('modalCancel'));
            }catch(e){if(live()||auth.currentUser?.uid===uid)alert(e.message||'취소 요청을 처리하지 못했어요.');}
            finally{if(live()){root.inert=false;refresh();}}
        };
        refresh();
    }catch(_){
        if(!live())return;
        status.textContent='예약을 불러오지 못했어요. 연결을 확인하고 다시 시도해 주세요.';
        button.textContent='다시 불러오기';
        button.disabled=false;
        button.onclick=()=>{button.disabled=true;loadMemberCancelPopup(target,clickedStamp);};
    }
}
function bindMemberCancelHold(grid){
    if(grid.dataset.memberCancelBound)return;
    grid.dataset.memberCancelBound='1';
    let gesture=null, suppress=null;
    const clear=()=>{if(gesture)clearTimeout(gesture.timer);gesture=null;};
    grid.addEventListener('pointerdown',e=>{
        clear();suppress=null;
        const cell=e.target.closest('.data-cell');
        if(!e.isPrimary||e.button!==0||memberCancelModeCurrent()||!memberCancelableCell(cell))return;
        const record={cell,id:cell.dataset.id,date:memberCancelDate(),x:e.clientX,y:e.clientY,pointer:e.pointerId};
        record.timer=setTimeout(()=>{
            if(gesture!==record||cell.dataset.id!==record.id||memberCancelDate()!==record.date||!cell.isConnected)return;
            if(startMemberCancelSelection(cell))suppress={cell,until:Infinity};
        },500);
        gesture=record;
    });
    grid.addEventListener('pointermove',e=>{
        if(gesture?.pointer===e.pointerId&&Math.hypot(e.clientX-gesture.x,e.clientY-gesture.y)>10)clear();
    });
    for(const event of ['pointerup','pointercancel','pointerleave'])grid.addEventListener(event,()=>{
        clear();
        if(suppress)suppress.until=performance.now()+500;
    });
    grid.addEventListener('scroll',clear,{passive:true});
    grid.addEventListener('contextmenu',e=>{if(memberCancelableCell(e.target.closest('.data-cell')))e.preventDefault();});
    grid.addEventListener('click',e=>{
        if(suppress?.cell===e.target.closest('.data-cell')&&performance.now()<=suppress.until){
            suppress=null;e.preventDefault();e.stopImmediatePropagation();
        }
    },true);
    grid.addEventListener('keydown',e=>{
        if(!memberCancelModeCurrent()||![' ','Enter'].includes(e.key))return;
        const cell=e.target.closest('.data-cell');
        if(memberCancelableCell(cell)){e.preventDefault();toggleMemberCancelCell(cell);}
    });
}
async function submitCheckedMemberSlots(items,mode,isCurrent,onProceed){
    if(!items.length||!isCurrent())return;
    const targets=await Promise.all(items.map(item=>getMemberGridCancelTarget(item,mode)));
    if(!isCurrent())return;
    if(targets.some(t=>!t))throw Error('선택 후 예약이 바뀌었어요. 화면을 다시 열어 확인해 주세요.');
    const pending=targets.every(t=>t.status==='PENDING');
    if(!pending&&targets.some(t=>t.status==='PENDING'))throw Error('가예약과 확정 예약은 한 종류씩 선택해 주세요.');
    const title=pending?'가예약 취소 요청':'확정 예약 취소·환불 요청';
    const step=pending?'관리자 앱 알림을 요청하고 문자 앱을 열어요. 문자는 직접 보내 주세요.':'다음 화면에서 환불 안내를 확인하고 취소 요청글을 등록해 주세요.';
    if(!confirm(title+' '+targets.length+'건을 진행할까요?\n'+buildCancelDetailText(targets)+'\n\n'+step)||!isCurrent())return;
    onProceed();
    if(!pending){openRefundPopup(targets);return;}
    await requestPendingMemberCancellation(targets);
}
async function submitMemberCancelSelection(){
    if(!memberCancelModeCurrent()||memberCancelMode.busy||!memberCancelMode.items.size)return;
    const mode=memberCancelMode;
    mode.busy=true;renderMemberCancelSelection();
    try{
        await submitCheckedMemberSlots([...mode.items.values()],mode,
            ()=>memberCancelMode===mode&&memberCancelModeCurrent(),stopMemberCancelSelection);
    }catch(e){if(auth.currentUser?.uid===mode.uid)alert(e.message||'예약을 확인하지 못했어요.');}
    finally{if(memberCancelMode===mode){mode.busy=false;renderMemberCancelSelection();}}
}

function onCellClick(e) {
    const el = e.target.closest('.data-cell');
    if(!el) return;
    if(venuePreviewReadOnly())return;
    if(memberCancelModeCurrent()){toggleMemberCancelCell(el);return;}

    const c = parseInt(el.dataset.c);
    const t = parseInt(el.dataset.t);

    if (isAdmin && isBatchMode) {
        toggleAdminBatchCell(el);
        return;
    }

    if(memberCancelableCell(el)||_reservationUiCellIsMine(el)) {
        openCancel(el); return;
    }
    if(el.classList.contains('booked') || el.classList.contains('fixed') || el.classList.contains('pending')) {
        if(isAdmin) openCancel(el);
        else alert("이미 예약된 시간입니다.");
        return;
    }
    if(el.classList.contains('past')) return;

    // 코트(시간)별 안내 팝업: 빈 예약칸을 실제로 선택하기 직전에만 표시
    if(!isAdmin && typeof window.maybeShowCourtTimePopup === 'function') {
        const currentDate = document.getElementById('hiddenDate').value;
        const intercepted = window.maybeShowCourtTimePopup({
            date: currentDate,
            center: currentCenter,
            court: c,
            time: t
        }, function(){ el.click(); });
        if(intercepted) return;
    }

    const courtStats = {};
    selected.forEach(s => { if (!courtStats[s.c]) courtStats[s.c] = []; courtStats[s.c].push(s.t); });
    const isSelected = selected.some(s => s.c === c && s.t === t);

    if (isSelected) { removeSelect(c, t); validateSelection(); return; }

    if (!isAdmin && selected.length >= 6) { alert("전체 코트 합산 최대 6시간까지만 예약 가능합니다."); return; }
    const usedCourts = Object.keys(courtStats).map(Number);
    if (!isAdmin && !usedCourts.includes(c) && usedCourts.length >= 2) { alert("최대 2개의 코트만 동시에 예약할 수 있습니다."); return; }
    const myCourtHours = courtStats[c] ? courtStats[c].length : 0;
    if (!isAdmin && myCourtHours >= 3) { alert("1개 코트당 최대 3시간까지만 이용 가능합니다."); return; }

    const isAdjacent = courtStats[c] && (courtStats[c].includes(t-1) || courtStats[c].includes(t+1));
    if (isAdjacent) { addSelect(c, t); }
    else {
        const isLastOneHourSlot = (t === 21);
        if (isLastOneHourSlot) {
            // 마지막 타임(21~22시)은 기본 2시간 규칙의 예외로 1시간 단독 예약을 허용
            addSelect(c, t);
            validateSelection();
            return;
        }

        if (!isAdmin && selected.length >= 5) { alert("잔여 시간이 부족합니다."); return; }
        const nextEl = document.getElementById(`c-${c}-${t+1}`);
        const isNextAvailable = nextEl && !nextEl.classList.contains('booked') && !nextEl.classList.contains('fixed') && !nextEl.classList.contains('pending') && !nextEl.classList.contains('blocked') && !nextEl.classList.contains('past');
        if (isNextAvailable) { addSelect(c, t); addSelect(c, t+1); }
        else {
            const prevEl = document.getElementById(`c-${c}-${t-1}`);
            const isPrevAvailable = prevEl && !prevEl.classList.contains('booked') && !prevEl.classList.contains('fixed') && !prevEl.classList.contains('pending') && !prevEl.classList.contains('blocked') && !prevEl.classList.contains('past');
            if(isPrevAvailable) { addSelect(c, t-1); addSelect(c, t); }
            else { addSelect(c, t); }
        }
    }
    validateSelection();
}

let bookingSelectionDate = '';

function addSelect(c, t) {
    if (selected.some(s => s.c === c && s.t === t)) return; // 중복 방지
    const el = document.getElementById(`c-${c}-${t}`);
    if (el) {
        // 지난 시간은 자동 선택에도 포함되면 안 됨
        if (el.classList.contains('past')) return;
        el.innerHTML = `<div class="orb select-orb">V</div>`;
        if (!selected.length) bookingSelectionDate = document.getElementById('hiddenDate')?.value || '';
        selected.push({c: c, t: t});
    }
}

function removeSelect(c, t) {
    selected = selected.filter(s => !(s.c === c && s.t === t));
    const el = document.getElementById(`c-${c}-${t}`);
    if (el) el.innerHTML = "";
}

function validateSelection() {
    const selCnt = document.getElementById('selCnt');
    const btn = document.getElementById('btnMainBook');

    if(venuePreviewReadOnly()){selected=[];selCnt.innerText=0;btn.disabled=true;updateSelectionSummary();return;}
    selCnt.innerText = selected.length;
    updateSelectionSummary();

    if (selected.length === 0) {
        btn.disabled = true;
        return;
    }

    // [검증] 1시간짜리 '외톨이' 예약이 있는지 확인
    // (예: 10,11,12시를 잡았다가 가운데 11시를 취소해서 10시(1시간), 12시(1시간) 이렇게 남는 경우 방지)

    const courtStats = {};
    selected.forEach(s => {
        if (!courtStats[s.c]) courtStats[s.c] = [];
        courtStats[s.c].push(s.t);
    });

    let hasIsolated = false;
    for (const c in courtStats) {
        const times = courtStats[c].sort((a,b) => a-b);
        // 연속된 덩어리 크기 확인
        let currentBlockSize = 1;
        for (let i = 0; i < times.length; i++) {
            if (i < times.length - 1 && times[i+1] === times[i] + 1) {
                currentBlockSize++;
           } else {
                // 덩어리가 끝났을 때 크기가 2 미만(즉 1시간)이면 검사
                if (currentBlockSize < 2) {
                    // [수정] 1시간짜리라도, 양옆이 꽉 차서 어쩔 수 없는 '틈새'이거나
                    // 마지막 타임(21~22시)이면 예외적으로 허용
                    const t = times[i]; // 현재 검사 중인 1시간짜리 시간

                    if (t === 21) {
                        // 마지막 타임은 1시간 단독 예약 허용
                    } else {
                        const prevEl = document.getElementById(`c-${c}-${t-1}`);
                        const nextEl = document.getElementById(`c-${c}-${t+1}`);

                        // 앞, 뒤 칸이 없는지(영업시간 밖) 또는 예약되어 있는지 확인
                        const isPrevBlocked = !prevEl || prevEl.classList.contains('booked') || prevEl.classList.contains('fixed') || prevEl.classList.contains('pending') || prevEl.classList.contains('blocked');
                        const isNextBlocked = !nextEl || nextEl.classList.contains('booked') || nextEl.classList.contains('fixed') || nextEl.classList.contains('pending') || nextEl.classList.contains('blocked');

                        if (isPrevBlocked && isNextBlocked) {
                            // 틈새시장이므로 허용 (hasIsolated를 true로 만들지 않음 = 통과)
                        } else {
                            hasIsolated = true; // 여유가 있는데 1시간만 잡은거면 차단
                        }
                    }
                }
                currentBlockSize = 1; // 리셋
            }
        }
    }

    updateSelectionSummary(hasIsolated && !isAdmin);
    if (hasIsolated && !isAdmin) { // 관리자는 자유롭게 허용
        btn.disabled = true;
        // 사용자에게 이유를 알려주려면 아래 주석 해제
        // alert("최소 2시간 단위여야 합니다. 1시간만 남은 구간이 있습니다.");
    } else {
        btn.disabled = false;
    }
}

function autoScroll() {
        const h = new Date().getHours();
        if(h>6) document.getElementById('gridArea').scrollLeft = (h-6)*40;
    }

function paint(d, id, coll) {
    const el = document.getElementById(`c-${d.court}-${d.time}`);
    if(!el) return;

    if (coll === 'reservations') {
        el.classList.remove('fixed', 'pending', 'booked', 'blocked'); // blocked 클래스 제거 추가
        el.innerHTML = "";
    }

    // 스타일 결정
    let statusClass = "booked-orb";

    // ▼▼▼ [추가] 블락(BLOCKED) 상태 처리 ▼▼▼
    if (d.status === 'BLOCKED') {
        statusClass = "blocked-orb";
        el.classList.add('booked'); // 일반 유저 클릭 방지용으로 booked 클래스도 같이 줌
        el.classList.add('blocked'); // 스타일용 클래스
    }
    // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲
    else if(d.status === 'PENDING') {
        statusClass = "pending-orb";
        el.classList.add('pending');
    } else if(d.status === 'FIXED' || coll === 'recurring') {
        statusClass = "fixed-orb";
        el.classList.add('fixed');
    } else {
        el.classList.add('booked');
    }

    if(venuePreviewReadOnly()){
        // Availability can be inspected, but no personal names, contacts or
        // approval identities are rendered for a venue outside the admin scope.
        for(const key of ['id','coll','info','ph','memberOwner','memberDate','memberCenter','memberStamp','adminBatchIdentity','approvalIdentity'])delete el.dataset[key];
        el.dataset.status=d.status||'';
        const label=d.status==='PENDING'?'대기':d.status==='BLOCKED'?'예약불가':d.status==='FIXED'||coll==='recurring'?'정기':'예약';
        el.innerHTML='<div class="orb '+statusClass+'">'+label+'</div>';
        return;
    }
    el.dataset.id = id;
    el.dataset.coll = coll;
    el.dataset.info = d.name;
    el.dataset.ph = d.phone;
    el.dataset.status = d.status;
    el.dataset.memberOwner=d.ownerId||d.uid||'';
    el.dataset.memberDate=d.date||'';
    el.dataset.memberCenter=d.center||'';
    el.dataset.memberStamp=memberGridSlotStamp(d);
    el.dataset.adminBatchIdentity = isAdmin ? adminBatchReservationIdentity(d) : "";
    el.dataset.approvalIdentity = isAdmin && d.status === "PENDING" ? reservationApprovalIdentity(d) : "";

    let txt = d.name;
    // 일반 이용자에게는 타인의 이름을 마스킹하되,
    // 관리자 대리예약이라도 이름+전화번호가 로그인 회원과 모두 같으면 본인 이름은 그대로 표시합니다.
    const isMyReservation = _reservationUiIsMine(d.name, d.phone);
    if(!isAdmin && !isMyReservation && txt && d.status !== 'BLOCKED') txt = txt.substring(0,1) + "**";

    if(!txt) txt = (d.status === 'PENDING') ? "대기" : "확정";

    el.innerHTML = `<div class="orb ${statusClass}">${txt}</div>`;
}

// Draw upright labels on the existing International photo (do not alter the photo).
function renderInternationalMapNumbers(mapContainer,centerData,venue){
    let layer=mapContainer.querySelector('.map-court-number-layer');
    if(!layer){
        layer=document.createElement('div');
        layer.className='map-court-number-layer';
        layer.setAttribute('aria-hidden','true');
        mapContainer.appendChild(layer);
    }
    layer.replaceChildren();
    layer.hidden=venue!=='국제';
    if(layer.hidden)return;
    for(const [number,pos] of Object.entries(centerData.pos||{})){
        if(!Array.isArray(pos)||pos.length!==4)continue;
        const [top,left,width,height]=pos;
        const badge=document.createElement('span');
        badge.className='map-court-number';
        badge.dataset.court=number;
        badge.style.left=(left+width/2)+'%';
        badge.style.top=(top+height/2)+'%';
        badge.textContent=number;
        layer.appendChild(badge);
    }
}
function showMap(courtNum, venue=currentCenter) {
    const centerData = Object.prototype.hasOwnProperty.call(CENTERS,venue)?CENTERS[venue]:null;
    if(!centerData)return; // 현재 지점 정보 가져오기

    // 1. 이미지 교체
    const imgEl = document.getElementById('mapImg');
    // 이미지가 설정되어 있으면 그 파일로, 없으면 기본안내 이미지(혹은 빈칸)
    const mapContainer = imgEl.closest('.map-container');
    const mapEmpty = document.getElementById('mapEmpty');
    const hasMap = !!centerData.img;
    mapContainer.hidden = !hasMap;
    mapEmpty.hidden = hasMap;
    if (hasMap) imgEl.src = centerData.img;
    else imgEl.removeAttribute('src');
    imgEl.onerror = function () {
        mapContainer.hidden = true;
        mapEmpty.hidden = false;
    };
    imgEl.alt = centerData.name + " 배치도";
    renderInternationalMapNumbers(mapContainer,centerData,venue);

    const legacyOffice = mapContainer.querySelector('.office-marker');
    if (legacyOffice) legacyOffice.hidden = venue !== '국제';
    const mapNote = document.getElementById('mapNote');
    if (mapNote) mapNote.textContent = venue === '국제' ? '선택한 코트 위치를 확인해 주세요.' : '사진 기준 개략도입니다. 코트 번호는 확정되었으며 실제 거리·방향과 차이가 있을 수 있습니다.';
    // 2. 제목 설정
    document.getElementById('mapTitle').innerText = centerData.pos?.[courtNum] ? `[${venue}] ${courtNum}코트 위치` : `[${venue}] 시설 배치 안내`;

    // 3. 빨간 박스 위치 잡기
    const box = document.getElementById('highlightBox');
    const posData = centerData.pos ? centerData.pos[courtNum] : null;
    box.style.transform = centerData.mapRotation ? `rotate(${centerData.mapRotation}deg)` : '';

    if (posData) {
        // 좌표 데이터가 있으면 박스를 해당 위치로 이동
        box.style.display = 'flex';
        box.style.top = posData[0] + "%";    // 위에서부터 거리
        box.style.left = posData[1] + "%";   // 왼쪽에서부터 거리
        box.style.width = posData[2] + "%";  // 너비
        box.style.height = posData[3] + "%"; // 높이
        box.innerText = ''; // All maps now show independent, consistently styled numbers.
        box.setAttribute("role", "img");
        box.setAttribute("aria-label", courtNum + "코트 위치");
    } else {
        // 좌표가 없으면(아직 설정 안함) 박스 숨김
        box.style.display = 'none';
    }

    // 모달 열기
    openModal('modalMap');
}

function formatBookingSelectionDate(value) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return '';
    const date = new Date(value+'T00:00:00Z');
    if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0,10) !== value) return '';
    return date.getUTCFullYear()+'년 '+(date.getUTCMonth()+1)+'월 '+date.getUTCDate()+'일 ('+'일월화수목금토'[date.getUTCDay()]+')';
}

// Presentation only: the existing slot validation remains authoritative.
function updateSelectionSummary(needsContinuousTime = false) {
    const label = document.getElementById('selectionSummary');
    const clear = document.getElementById('clearSelectionButton');
    if (!label || !clear) return;
    clear.hidden = selected.length === 0;
    document.getElementById('view-res')?.classList?.toggle?.('booking-selection-active',selected.length>0);
    label.dataset.warning = String(needsContinuousTime);
    if (!selected.length) { bookingSelectionDate = ''; label.textContent = '원하는 시간대를 선택하세요'; return; }
    const courts = new Map();
    selected.forEach(({c,t}) => { if (!courts.has(c)) courts.set(c,[]); courts.get(c).push(t); });
    const parts = [...courts].sort((a,b)=>a[0]-b[0]).map(([court,times]) => {
        times.sort((a,b)=>a-b);
        const ranges=[];
        let start=times[0], end=start;
        for (const time of times.slice(1)) {
            if(time===end+1) end=time;
            else { ranges.push(String(start).padStart(2,'0')+':00–'+String(end+1).padStart(2,'0')+':00'); start=end=time; }
        }
        ranges.push(String(start).padStart(2,'0')+':00–'+String(end+1).padStart(2,'0')+':00');
        return court+'코트 '+ranges.join(', ');
    });
    const date = formatBookingSelectionDate(bookingSelectionDate);
    label.textContent = [date, ...parts, '총 '+selected.length+'시간'].filter(Boolean).join(' · ')+(needsContinuousTime ? ' — 연속 2시간 이상 선택해 주세요' : '');
}
function clearBookingSelection() {
    [...selected].forEach(({c,t}) => removeSelect(c,t));
    validateSelection();
}
document.addEventListener('DOMContentLoaded', () => {
    const count=document.getElementById('selCnt');
    if(count) new MutationObserver(() => { if(!selected.length) updateSelectionSummary(); }).observe(count,{childList:true,subtree:true,characterData:true});
});
