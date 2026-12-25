/*
 * STEP 17 - Booking Core: booking modal + payment execution + reservation save
 *
 * Moved from dev/index.dev.html:
 * - setPayMethod(m)
 * - copyAcc()
 * - openBook()
 * - reCAPTCHA callbacks
 * - doPay()
 * - saveBook()
 *
 * STEP 17 note:
 * - saveBook(uid) was originally moved here without transaction changes.
 * - 2026-11-10: bounded HTTP 429 recovery and same-request recognition added.
 * - Transaction read-before-write order and reservation fields remain preserved.
 * - dev/index.dev.html now only keeps a marker comment for saveBook.
 */

var bookingPriceState = { status: 'idle', request: 0, context: '' };
var bookingSaveInProgress = false;
var bookingPaymentInProgress = false;

function isBookingRateLimitError(error) {
    return /(?:^|\/)resource-exhausted$/.test(String(error && error.code || '')) ||
        Number(error && error.status) === 429 ||
        /Server responded with status 429\b/.test(String(error && error.message || ''));
}

async function runBookingTransactionWithRetry(operation) {
    // The SDK maps an unstructured HTTP 429 to "unknown", which it does not retry.
    // Keep the same requestId and re-read every slot in each atomic transaction.
    for (let attempt = 0; ; attempt++) {
        try { return await db.runTransaction(operation); }
        catch (error) {
            if (!isBookingRateLimitError(error) || attempt >= 2 || /quota|daily/i.test(String(error.message || ''))) throw error;
            await new Promise(resolve => setTimeout(resolve, [1000, 2500][attempt] + Math.floor(Math.random() * 300)));
        }
    }
}

function getBookingPriceSelectionKey() {
    return JSON.stringify([currentCenter, document.getElementById('hiddenDate').value,
        selected.map(s => [s.c, s.t]).sort((a,b)=>a[0]-b[0]||a[1]-b[1]), document.getElementById('isLocal').checked,
        typeof currentUser !== 'undefined' ? currentUser?.uid || null : null, typeof isAdmin !== 'undefined' && isAdmin]);
}

function getBookingPriceContext() {
    try {
        const policy = typeof getVenuePolicy==='function' ? getVenuePolicy(currentCenter) : {
            prices, nightStartHour:window.nightStartHour, seasonalPricing:window.seasonalPricings,
            bankName:typeof bankName!=='undefined'?bankName:'', bankAccount:typeof bankAccount!=='undefined'?bankAccount:''
        };
        // Compare effective booking inputs, not Firestore object key order or unrelated venue/contact settings.
        const seasons = (policy.seasonalPricing||[]).map(s=>[s.start,s.end,s.nightStart]);
        return JSON.stringify([getBookingPriceSelectionKey(),policy.prices,policy.nightStartHour,seasons,
            policy.bankName,policy.bankAccount]);
    } catch (_) {return null;}
}

function isBookingPriceReady() {
    const context=getBookingPriceContext();
    return bookingPriceState.status === 'ready' && context!==null && bookingPriceState.context === context;
}

async function refreshBookingPrice() {
    const request = ++bookingPriceState.request;
    const selectionKey = getBookingPriceSelectionKey();
    const status = document.getElementById('bookingPriceStatus');
    const retry = document.getElementById('bookingPriceRetry');
    if (retry) retry.hidden = true;
    bookingPriceState.status = 'loading';
    bookingPriceState.context = '';
    document.getElementById('txtPrice').innerText = '확인 중';
    if (status) status.textContent = '요금 설정을 불러오는 중입니다.';
    updateBookingSubmitAvailability();
    try {
        const config = await loadConfig();
        const venuePolicy=typeof getVenuePolicy==='function'?getVenuePolicy(currentCenter):null;
        const configuredPrices = config && config.exists && (venuePolicy?.mode==='custom'?venuePolicy.prices.flat():config.data().prices);
        if (!Array.isArray(configuredPrices) || configuredPrices.length !== 8 ||
            configuredPrices.some(value => typeof value !== 'number' || !Number.isFinite(value) || value < 0)) {
            throw new Error('요금표를 확인할 수 없습니다.');
        }
        syncBookingPaymentAvailability();
        const seasons = venuePolicy?.mode==='custom'?venuePolicy.seasonalPricing:await loadSeasonalPricings();
        if (seasons === null) throw new Error('계절 설정을 불러오지 못했습니다.');
        if (request !== bookingPriceState.request) return false;
        if (selectionKey !== getBookingPriceSelectionKey()) throw new Error('예약 선택이 변경되었습니다.');
        bookingPriceState.status = 'ready';
        calcPay();
        if (status) status.textContent = '';
        updateBookingSubmitAvailability();
        return true;
    } catch (err) {
        if (request !== bookingPriceState.request) return false;
        bookingPriceState.status = 'error';
        bookingPriceState.context = '';
        document.getElementById('txtPrice').innerText = '확인 불가';
        if (status) status.textContent = '요금 설정을 확인하지 못했습니다. 요금 다시 확인 버튼을 눌러 다시 시도해 주세요.';
        if (retry) retry.hidden = false;
        updateBookingSubmitAvailability();
        return false;
    }
}

// ===== v10 자동화 도구 이용 제한 고지 =====
function ensureAutomationPolicyBookingBox() {
    const modal = document.getElementById('modalBook');
    const payBtn = document.getElementById('btnDoPay');
    if (!modal || !payBtn) return;
    const enabled = (typeof isAutomationPolicyEnabled !== 'function') || isAutomationPolicyEnabled('bookingConsentEnabled');
    const existing = document.getElementById('automationPolicyBookingBox');
    if (!enabled) {
        if (existing) existing.remove();
        return;
    }
    if (existing) return;
    const box = document.createElement('div');
    box.id = 'automationPolicyBookingBox';
    box.style.cssText = 'margin:12px 0;padding:11px 12px;border:1px solid #fca5a5;border-radius:10px;background:#fff1f2;color:#7f1d1d;font-size:.78rem;line-height:1.5;';
    box.innerHTML = '<b>⚠️ 공정 예약 이용 안내</b><br>매크로·자동화 도구·비정상적 반복 요청 등 공정한 예약을 저해하는 행위가 확인되면 운영규정에 따라 예약 취소, 이용 제한 또는 계정 차단 조치가 이루어질 수 있습니다. 시스템 장애 유발, 부정한 명령 입력 등 위법성이 확인되는 경우 관계기관 신고 및 법적 조치가 진행될 수 있습니다.<label style="display:flex;gap:7px;align-items:flex-start;margin-top:9px;font-weight:700;"><input id="chkAutomationPolicy" type="checkbox" onchange="updateBookingSubmitAvailability()" style="margin-top:3px;"> 위 내용을 확인했으며 공정 예약 규정을 준수하겠습니다.</label>';
    payBtn.parentNode.insertBefore(box, payBtn);
}

function updateBookingSubmitAvailability() {
    const btn = document.getElementById('btnDoPay');
    if (!btn) return;
    const priceReady = isBookingPriceReady();
    const consentRequired = (typeof isAutomationPolicyEnabled !== 'function') || isAutomationPolicyEnabled('bookingConsentEnabled');
    const checked = !consentRequired || !!(document.getElementById('chkAutomationPolicy') && document.getElementById('chkAutomationPolicy').checked);
    const captchaOk = !!_recaptchaToken;
    const enabled = !bookingSaveInProgress && !bookingPaymentInProgress && priceReady && (isAdmin || (checked && captchaOk));
    btn.disabled = !enabled;
    btn.style.opacity = enabled ? '1' : '0.4';
    btn.style.pointerEvents = enabled ? 'auto' : 'none';
}

function isCardPaymentEnabled() {
    try {return typeof useCardPay !== 'undefined' && useCardPay === true && (typeof getVenuePolicy!=='function'||getVenuePolicy(currentCenter).useCardPay===true);}catch(_){return false;}
}

function syncBookingPaymentAvailability() {
    const card = document.getElementById('mthPay');
    if (card) card.style.display = isCardPaymentEnabled() ? 'block' : 'none';
    if (!isCardPaymentEnabled()) setPayMethod('TRANSFER');
}

function setPayMethod(m) {
    if (m === 'PAY' && !isCardPaymentEnabled()) m = 'TRANSFER';
    currentPayMethod = m;

    const payTab = document.getElementById('mthPay');
    const transferTab = document.getElementById('mthTransfer');
    const transferInfo = document.getElementById('transferInfo');

    if (payTab) payTab.classList.toggle('active', m === 'PAY');
    if (transferTab) transferTab.classList.toggle('active', m === 'TRANSFER');
    if (transferInfo) transferInfo.style.display = (m === 'TRANSFER') ? 'block' : 'none';
    const submit = document.getElementById('btnDoPay');
    if (submit) submit.textContent = m === 'TRANSFER' ? '예약 신청하기' : '결제하고 예약 신청';
}

function copyAcc() {
    const accEl = document.getElementById('dispAcc');
    const accText = accEl ? accEl.innerText : '';

    if (!accText) {
        alert('복사할 계좌번호가 없습니다.');
        return;
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(accText).then(() => alert('복사됨')).catch(() => {
            fallbackCopyAccount(accText);
        });
        return;
    }

    fallbackCopyAccount(accText);
}

function fallbackCopyAccount(text) {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();

    try {
        document.execCommand('copy');
        alert('복사됨');
    } catch (err) {
        alert('복사 실패: ' + text);
    } finally {
        document.body.removeChild(textarea);
    }
}


/* STEP 14 - booking modal opener moved from dev/index.dev.html */
/* ▼▼▼ [수정] 예약창 열기 (요일 선택 제한 해제: 월~일 전체 표시) ▼▼▼ */
/* [수정] 예약 팝업 열기 (관리자 전화번호 undefined 방지) */
function openBook() {
    if(typeof venuePreviewReadOnly==='function'&&venuePreviewReadOnly())return alert('조회 전용 구장입니다.');
    if(!isAdmin && !currentUser) {
        alert("로그인이 필요합니다.");
        openModal('modalLogin');
        return;
    }
    if(!isAdmin && selected.length > 6) { alert("6시간 초과입니다."); return; }
    
    // 마지막 타임 경고
    const hasLastTime = selected.some(s => s.t === 21);
    if(hasLastTime) {
        alert("21시~22시 마지막 타임 예약자 분들은 22시 5분전 경기종료, 조명off 후 퇴장 하셔야 합니다.");
    }

    // 결제수단 UI 처리
    const btnCard = document.getElementById('mthPay');
    if (isCardPaymentEnabled()) {
        btnCard.style.display = 'block'; setPayMethod('PAY'); 
    } else {
        btnCard.style.display = 'none'; setPayMethod('TRANSFER');
    }
    
    const date = document.getElementById('hiddenDate').value;
    
    // ▼▼▼ [개선] 예약 상세 정보 표시 ▼▼▼
    // 선택한 예약을 코트별로 그룹화
    const groupedByCourt = {};
    selected.forEach(s => {
        if (!groupedByCourt[s.c]) {
            groupedByCourt[s.c] = [];
        }
        groupedByCourt[s.c].push(s.t);
    });
    
    // Presentation only: retain the selected slots and all tariff/payment logic.
    const safeText = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]));
    const venueName = typeof CENTERS !== 'undefined' && CENTERS[currentCenter] ? CENTERS[currentCenter].name : currentCenter;
    const formattedDate = new Intl.DateTimeFormat('ko-KR', {year:'numeric',month:'long',day:'numeric',weekday:'short'}).format(new Date(date + 'T12:00:00'));
    let detailHTML = '<div class="booking-venue-label">선택한 구장</div><h3 class="booking-venue-name">' + safeText(venueName) + '</h3><div class="booking-summary-date">' + safeText(formattedDate) + '</div><dl class="booking-slot-list">';
    Object.keys(groupedByCourt).sort((a,b) => a-b).forEach(court => {
        const times = [...new Set(groupedByCourt[court])].sort((a,b) => a-b);
        const ranges = [];let first = times[0], last = times[0];
        times.slice(1).forEach(time => { if (time === last + 1) last = time; else { ranges.push([first,last+1]);first = last = time; } });
        ranges.push([first,last+1]);
        const timeLabel = ranges.map(([from,to]) => String(from).padStart(2,'0') + ':00–' + String(to).padStart(2,'0') + ':00').join(' · ');
        detailHTML += '<div><dt>' + safeText(court) + '코트</dt><dd>' + safeText(timeLabel) + '</dd></div>';
    });
    detailHTML += '</dl><div class="booking-total-hours">총 ' + selected.length + '시간</div>';

    document.getElementById('modalInfo').innerHTML = detailHTML;
    // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲
    
    const savedWeather = localStorage.getItem('tenniskj_weather_v2');
    if (savedWeather) {
        const wData = JSON.parse(savedWeather).data;
        const idx = wData.daily.time.indexOf(date);
        if (idx !== -1) {
            const rain = wData.daily.precipitation_probability_max[idx];
            const wind = wData.daily.wind_speed_10m_max[idx];
            
            let warnMsg = "";
            if (rain >= 50) warnMsg = `☔ 이날은 <b>비 예보(${rain}%)</b>가 있습니다. 기상 상황을 확인해주세요.`;
            else if (wind >= 7) warnMsg = `🌬️ 이날은 <b>강풍(${wind}m/s)</b>이 예상됩니다.`;

            if (warnMsg) {
                document.getElementById('modalInfo').innerHTML += 
                `<div style="margin-top:8px; color:#b91c1c; font-size:0.85rem; background:#fee2e2; padding:6px; border-radius:4px;">${warnMsg}</div>`;
            }
        }
    }
    const inpName = document.getElementById('bkName');
    const inpPhone = document.getElementById('bkPhone');
    const boxLocal = document.getElementById('isLocal').parentElement; 
    const adminBtns = document.getElementById('adminBtns');
    const recurBox = document.getElementById('recurOptionBox');

    if(isAdmin) {
        const adminPreset = window.__adminAdditionalBookingPreset || null;
        inpName.value = adminPreset?.name || adminDefaultName || "관리자"; // 추가대관이면 기존 예약자 승계
        inpName.dataset.memberUid = adminPreset?.uid || '';
        inpName.readOnly = false;
        inpName.style.background = "#fff";
        
        // 추가대관이면 기존 예약자의 전화번호를 자동 승계
        inpPhone.value = adminPreset?.phone || ((typeof admPh !== 'undefined' && admPh) ? admPh : ""); 
        inpPhone.readOnly = false; // 관리자는 수정 가능하게 설정
        inpPhone.style.background = "#fff";
        if (typeof window.prepareAdminReservationMemberTools === 'function') {
            window.prepareAdminReservationMemberTools('book');
        }
        
        boxLocal.style.display = 'none';
        adminBtns.style.display = 'block';
        recurBox.style.display = 'block';
        
        // 정기 대관 시작일 자동 세팅
        document.getElementById('recurStart').value = date;
        document.getElementById('recurEnd').value = "";
        
        const dayCheckContainer = document.getElementById('recurDayChecks');
        dayCheckContainer.innerHTML = "";
        
        const days = [
            {v:1, n:'월'}, {v:2, n:'화'}, {v:3, n:'수'}, {v:4, n:'목'}, {v:5, n:'금'},
            {v:6, n:'토'}, {v:0, n:'일'}
        ];
        
        const curDayNum = new Date(date).getDay();

        days.forEach(d => {
            const isChecked = (d.v === curDayNum) ? "checked" : "";
            dayCheckContainer.innerHTML += `
                <label style="font-size:0.85rem; display:flex; align-items:center; margin-right:8px; margin-bottom:4px;">
                    <input type="checkbox" class="chk-recur-day" value="${d.v}" ${isChecked} style="accent-color:var(--primary);"> ${d.n}
                </label>`;
        });

    } else {
        // 일반 사용자
        inpName.value = currentUser.name;
        inpName.readOnly = true;
        inpName.style.background = "#eee";
        inpPhone.value = currentUser.phone;
        inpPhone.readOnly = true; // [추가] 일반 유저는 수정 불가
        
        boxLocal.style.display = 'flex';
        adminBtns.style.display = 'none';
        recurBox.style.display = 'none';

        const chkLocal = document.getElementById('isLocal');
        if(currentUser.isCitizen) {
            chkLocal.checked = true;
            chkLocal.nextElementSibling.innerHTML = `일반 요금`;
        } else {
            chkLocal.checked = false;
            chkLocal.nextElementSibling.innerHTML = `일반 요금`;
        }
    }

    ensureAutomationPolicyBookingBox();
    const policyCheck = document.getElementById('chkAutomationPolicy');
    if (policyCheck) policyCheck.checked = false;

    // ▼▼▼ [매크로 방지] 모달 열 때마다 reCAPTCHA 초기화 ▼▼▼
    const btn = document.getElementById('btnDoPay');
    if (!isAdmin) {
        document.getElementById('recaptchaBox').style.display = 'flex';
        btn.style.opacity = '0.4';
        btn.style.pointerEvents = 'none';
        // reCAPTCHA 위젯 리셋 (모달 재오픈 시 체크 초기화)
        try {
            if (typeof grecaptcha !== 'undefined') grecaptcha.reset();
        } catch(e) {}
    } else {
        // 관리자는 reCAPTCHA 없이 바로 결제 가능
        document.getElementById('recaptchaBox').style.display = 'none';
        btn.style.opacity = '1';
        btn.style.pointerEvents = 'auto';
    }
    // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲
    updateBookingSubmitAvailability();

    openModal('modalBook');
    return refreshBookingPrice();
}


/* STEP 15 - payment execution moved from dev/index.dev.html */
/* ========== [매크로 방지] Google reCAPTCHA v2 콜백 ========== */
    let _recaptchaToken = null;

    // reCAPTCHA 체크박스 완료 시 Google이 자동으로 호출
    window.onRecaptchaSuccess = function(token) {
        _recaptchaToken = token;
        updateBookingSubmitAvailability();
    };

    // 토큰 만료 시 (2분 후 자동 만료) Google이 자동으로 호출
    window.onRecaptchaExpired = function() {
        _recaptchaToken = null;
        updateBookingSubmitAvailability();
    };
    /* ========== [매크로 방지] reCAPTCHA 콜백 끝 ========== */

    async function doPay() {
        if (bookingPaymentInProgress || bookingSaveInProgress) return;
        bookingPaymentInProgress = true;
        updateBookingSubmitAvailability();
        try { return await executeBookingPayment(); }
        finally {
            bookingPaymentInProgress = false;
            updateBookingSubmitAvailability();
        }
    }

    async function refreshChangedBookingQuote(initialSelection, consumedCaptcha=false) {
        if (consumedCaptcha && !isAdmin) {
            _recaptchaToken=null;
            try { if(typeof grecaptcha!=='undefined') grecaptcha.reset(); } catch(_) {}
        }
        const modal=document.getElementById('modalBook');
        if (getBookingPriceSelectionKey()===initialSelection && (!modal || modal.style.display==='flex')) {
            await refreshBookingPrice();
            alert('예약 요금 또는 입금 정보가 변경되었습니다. 새로 확인된 내용을 확인하고 다시 신청해 주세요.');
        } else {
            alert('예약 구장 또는 선택 시간이 변경되었습니다. 예약창을 닫고 다시 선택해 주세요.');
            updateBookingSubmitAvailability();
        }
    }

    async function executeBookingPayment() {
        if (!isBookingPriceReady()) {
            updateBookingSubmitAvailability();
            alert('요금 설정 확인이 끝난 뒤 다시 시도해주세요.');
            return;
        }
        if (currentPayMethod !== 'TRANSFER' && !isCardPaymentEnabled()) {
            setPayMethod('TRANSFER');
            syncBookingPaymentAvailability();
            alert('현재 카드 결제는 사용할 수 없습니다. 계좌이체로 진행해주세요.');
            return;
        }
        if(isAdmin && confirm("관리자 권한으로 결제 없이 예약하시겠습니까?")) { await saveBook("ADMIN"); return; }
        if(!currentUser && !isAdmin) return alert("로그인 정보가 없습니다.");
        const consentRequired = (typeof isAutomationPolicyEnabled !== 'function') || isAutomationPolicyEnabled('bookingConsentEnabled');
        if (!isAdmin && consentRequired && !(document.getElementById('chkAutomationPolicy') && document.getElementById('chkAutomationPolicy').checked)) {
            alert('공정 예약 이용 안내를 확인하고 동의해주세요.');
            return;
        }

        // ▼▼▼ [매크로 방지] reCAPTCHA 미완료 시 차단 (2중 안전장치) ▼▼▼
        if (!isAdmin && !_recaptchaToken) {
            alert("'나는 로봇이 아닙니다' 확인을 먼저 해주세요.");
            return;
        }
        // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲

        const amt = parseInt(document.getElementById('txtPrice').innerText.replace(/,/g,''));
        const initialContext=getBookingPriceContext();
        const initialSelection=getBookingPriceSelectionKey();
        const initialCenter=currentCenter, initialMethod=currentPayMethod;
        const unchanged=()=> {
            const modal=document.getElementById('modalBook');
            return (!modal||modal.style.display==='flex')&&currentCenter===initialCenter&&currentPayMethod===initialMethod&&getBookingPriceContext()===initialContext&&isBookingPriceReady();
        };
        
        // ▼▼▼ [개선] 예약 내역 요약 생성 ▼▼▼
        const date = document.getElementById('hiddenDate').value;
        const groupedByCourt = {};
        selected.forEach(s => {
            if (!groupedByCourt[s.c]) groupedByCourt[s.c] = [];
            groupedByCourt[s.c].push(s.t);
        });
        
        let summary = Object.keys(groupedByCourt).sort((a,b) => a-b).map(court => {
            const times = groupedByCourt[court].sort((a,b) => a-b);
            const timeStr = times.map(t => `${String(t).padStart(2,'0')}시`).join(', ');
            return `${court}코트 ${timeStr}`;
        }).join('\n');
        // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲
        
        if(currentPayMethod === 'TRANSFER') {
            try {
                await loadConfig(true);
                const policy=typeof getVenuePolicy==='function'?getVenuePolicy(initialCenter):null;
                // A background seasonal request must settle before comparing the confirmed quote.
                if (policy?.mode!=='custom' && typeof loadSeasonalPricings==='function' && await loadSeasonalPricings()===null) {
                    throw new Error('seasonal pricing unavailable');
                }
            } catch (_) { return alert('입금계좌 또는 요금 설정을 확인할 수 없습니다. 연결을 확인하고 다시 시도해 주세요.'); }
            if(!unchanged())return refreshChangedBookingQuote(initialSelection);
            const expiryTerms = await loadTransferExpiryTerms({center:initialCenter});
            if(!unchanged())return refreshChangedBookingQuote(initialSelection);
            const expiryNotice = expiryTerms ? formatTransferExpiryNotice(expiryTerms.minutes) : expiryTerms === undefined ? '\n\n승인 기한을 확인하지 못했습니다. 기한을 확인하려면 취소 후 다시 시도해 주세요. 지금 신청하면 이 가예약에는 자동취소가 적용되지 않습니다.' : '';
            const venuePolicy=typeof getVenuePolicy==='function'?getVenuePolicy(currentCenter):{bankName,bankAccount};
            if(!venuePolicy.bankAccount)return alert('이 구장의 입금계좌가 아직 확인되지 않았습니다. 관리자에게 문의해 주세요.');
            const confirmMsg = `📅 ${date}\n${summary}\n\n💰 ${amt.toLocaleString()}원${expiryNotice}\n\n${venuePolicy.bankName} ${venuePolicy.bankAccount}\n가예약을 신청하시겠습니까?`;
            if(!confirm(confirmMsg)) return;

            // ▼▼▼ [매크로 방지] 서버 측 reCAPTCHA 검증 ▼▼▼
            if (!isAdmin) {
                try {
                    const vRes = await fetch('/verify-recaptcha', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ token: _recaptchaToken })
                    });
                    const vData = await vRes.json();
                    if (!vData.success) {
                        alert('본인 확인에 실패했습니다. 다시 시도해주세요.');
                        try { if (typeof grecaptcha !== 'undefined') grecaptcha.reset(); } catch(e) {}
                        _recaptchaToken = null;
                        document.getElementById('btnDoPay').style.opacity = '0.4';
                        document.getElementById('btnDoPay').style.pointerEvents = 'none';
                        return;
                    }
                } catch(e) {
                    console.warn('reCAPTCHA 서버 검증 실패, 진행 허용:', e);
                }
            }
            // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲

            if(!unchanged())return refreshChangedBookingQuote(initialSelection,true);
            await saveBook("TRANSFER", expiryTerms, expiryTerms === undefined);
            return;
        }

        // ▼▼▼ [매크로 방지] 카드결제도 서버 측 reCAPTCHA 검증 ▼▼▼
        if (!isAdmin) {
            try {
                const vRes = await fetch('/verify-recaptcha', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ token: _recaptchaToken })
                });
                const vData = await vRes.json();
                if (!vData.success) {
                    alert('본인 확인에 실패했습니다. 다시 시도해주세요.');
                    try { if (typeof grecaptcha !== 'undefined') grecaptcha.reset(); } catch(e) {}
                    _recaptchaToken = null;
                    document.getElementById('btnDoPay').style.opacity = '0.4';
                    document.getElementById('btnDoPay').style.pointerEvents = 'none';
                    return;
                }
            } catch(e) {
                console.warn('reCAPTCHA 서버 검증 실패, 진행 허용:', e);
            }
        }
        // ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲

        const buyerName = currentUser ? currentUser.name : "관리자";
        const buyerTel = currentUser ? currentUser.phone : admPh;

        if(!unchanged()||!isCardPaymentEnabled())return refreshChangedBookingQuote(initialSelection,true);
        IMP.request_pay({
            pg: "kakaopay", 
            merchant_uid: "res_"+new Date().getTime(),
            name: `테니스장 ${selected.length}건`, 
            amount: amt,
            buyer_name: buyerName, 
            buyer_tel: buyerTel
        }, function(rsp) {
            if(rsp.success) {
                if(!unchanged())return alert('결제는 완료되었으나 예약 정보가 변경되었습니다. 추가 결제하지 말고 관리자에게 문의해 주세요.');
                saveBook(rsp.imp_uid);
            }
            else alert("결제 실패: " + rsp.error_msg);
        });
    }



/* STEP 17 - reservation save moved from dev/index.dev.html */
function bookingVenueCourts(center) {
    const counts={'국제':8,'능동':8,'동부':7,'원도심':4};
    return Object.prototype.hasOwnProperty.call(counts,center)?counts[center]:0;
}
/* [수정] 예약 저장 함수 (화면 입력값 우선 사용) */
// Only reservations whose applicants saw the current deadline can be expired.
async function loadTransferExpiryTerms({forMyReservations=false,center=(typeof currentCenter!=='undefined'?currentCenter:'국제')}={}) {
    if (typeof APP_ENV === 'undefined' || APP_ENV.mode !== 'production' || isAdmin ||
        !bookingVenueCourts(center)) return null;
    // Only a successful explicit null response means no policy is in effect.
    // Older WebViews lack AbortSignal.timeout(), and cold starts can exceed 1.8s.
    for (const timeoutMs of [3000, 6000]) {
        const controller = typeof AbortController === 'function' ? new AbortController() : null;
        let timer;
        try {
            const request = (async () => {
                const response = await fetch('https://asia-northeast3-tenniskj.cloudfunctions.net/reservationExpiryTerms', {
                    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({data:{center}}),
                    ...(controller ? {signal:controller.signal} : {}), cache:'no-store'
                });
                if (!response.ok) throw new Error('Approval deadline request failed');
                const payload = await response.json();
                const p = Object.prototype.hasOwnProperty.call(payload, 'result') ? payload.result : payload.data;
                if (p === null) return null;
                if (Number.isSafeInteger(p?.sinceMs) && p.sinceMs > 0 && Number.isInteger(p.minutes) &&
                    p.minutes>=15 && p.minutes<=10080) return {sinceMs:p.sinceMs, minutes:p.minutes};
                throw new Error('Approval deadline response was invalid');
            })();
            const timeout = new Promise((_, reject) => {
                timer = setTimeout(() => {
                    reject(new Error('Approval deadline request timed out'));
                    controller?.abort();
                }, timeoutMs);
            });
            return await Promise.race([request, timeout]);
        } catch (_) {
            // Try again without treating a transport failure as a disabled policy.
        } finally {
            clearTimeout(timer);
        }
    }
    return undefined;
}

function formatTransferExpiryNotice(minutes) {
    const hours = Math.floor(minutes / 60);
    const remainder = minutes % 60;
    const duration = hours
        ? `${hours}시간${remainder ? ' '+remainder+'분' : ''} (${minutes}분)`
        : `${minutes}분`;
    return `\n\n⏳ 승인 기한: 가예약 접수 후 ${duration}\n입금했더라도 기한 내 관리자 승인이 없으면 자동취소될 수 있습니다.`;
}

function bookingResultExpiryMinutes({ isAdmin, uid, center, expiryTerms }) {
    return !isAdmin && uid === 'TRANSFER' && bookingVenueCourts(center) ? expiryTerms?.minutes ?? null : null;
}

function showExpiryLookupWarningInReceipt() {
    const summary = document.getElementById('bookingResultDialog')?.querySelector('.booking-result-amount');
    if (!summary) return;
    const warning = document.createElement('p');
    warning.className = 'booking-result-bank';
    warning.textContent = '신청 전에 승인 기한을 확인하지 못해 이 가예약에는 자동취소가 적용되지 않습니다.';
    summary.insertAdjacentElement('afterend', warning);
}

async function saveBook(uid, expiryTerms = null, expiryLookupUnavailable = false) {
    if (bookingSaveInProgress) return;
    bookingSaveInProgress = true;
    updateBookingSubmitAvailability();
    try { return await performBookingSave(uid, expiryTerms, expiryLookupUnavailable); }
    finally {
        bookingSaveInProgress = false;
        updateBookingSubmitAvailability();
    }
}

async function performBookingSave(uid, expiryTerms, expiryLookupUnavailable) {
    const bookingCenter = currentCenter;
    const receiptAccount = uid==='TRANSFER'&&!isAdmin ? getVenuePolicy(bookingCenter) : null;
    if(receiptAccount&&!receiptAccount.bankAccount)return alert('이 구장의 입금계좌가 아직 확인되지 않았습니다.');
    if(isAdmin&&typeof canManageVenue==='function'&&!canManageVenue(bookingCenter))return alert('담당 구장만 관리할 수 있습니다.');
    if (!bookingVenueCourts(bookingCenter) || (!isAdmin && typeof isPublicCenter==='function' && !isPublicCenter(bookingCenter))) {
        alert('현재 예약할 수 없는 구장입니다. 구장 공개 상태를 다시 확인해 주세요.'); return;
    }
    const date = document.getElementById('hiddenDate').value;
    const rawAdminName = isAdmin ? (document.getElementById("bkName").value || "").trim() : "";
    const bkName = isAdmin ? (rawAdminName || adminDefaultName || "관리자") : (currentUser ? currentUser.name : "회원");
    const bkPhone = isAdmin ? document.getElementById('bkPhone').value : (currentUser ? currentUser.phone : '');

    // [2026-09-22 편의개선] 관리자는 신규/대관 예약을 이름만으로도 등록 가능
    // 일반 회원 예약은 기존 회원정보의 전화번호를 그대로 사용합니다.
    if(!isAdmin && !bkPhone) {
        alert('회원 전화번호 정보가 없습니다. 회원정보를 확인해주세요.');
        return;
    }

    const initialStatus = isAdmin ? 'BOOKED' : 'PENDING';
    const payMethod = (uid === 'TRANSFER') ? '계좌이체' : (uid === 'ADMIN' ? '관리자등록' : '카드결제');
    const amt = document.getElementById('txtPrice').innerText;
    const stagedTransfer = !isAdmin && uid === 'TRANSFER' && bookingVenueCourts(bookingCenter)>0;
    const quoteWon = Number(String(amt).replace(/[,\s]/g,''));
    const slots = [...selected].map(s => ({ ...s })).sort((a,b) => (a.c - b.c) || (a.t - b.t));
    if (!slots.length || slots.some(s=>!Number.isInteger(s.c)||s.c<1||s.c>bookingVenueCourts(bookingCenter)||!Number.isInteger(s.t)||s.t<0||s.t>23)) {
        alert('코트 및 시간을 다시 선택해 주세요.'); return;
    }
    const paidAsCitizen=!!document.getElementById('isLocal')?.checked;
    const unitQuotes=typeof getMatrixPriceBySlot==='function'?slots.map(s=>getMatrixPriceBySlot(date,s.t,paidAsCitizen,bookingCenter)):[];
    let timeStr = slots.map(s => `${s.t}시`).join(', ');
    let courtTimeStr = formatCourtTimeSummary(slots);
    const actorUid = (auth.currentUser && auth.currentUser.uid) ? auth.currentUser.uid : (currentUser && currentUser.uid ? currentUser.uid : 'guest');
    const requestStartedAtMs = Date.now();
    const requestId = createBookingRequestId(actorUid);
    const clientId = getMacroClientId();

    const attemptMeta = {
        uid: actorUid,
        requestId,
        clientId,
        requestStartedAtMs,
        name: bkName || '',
        phone: bkPhone || '',
        center: bookingCenter,
        date,
        slots: slots.map(s => ({ court: s.c, time: s.t })),
        slotCount: slots.length,
        paymentMethod: payMethod,
        amountText: amt,
        userAgent: navigator.userAgent || '',
        actorRole: isAdmin ? 'ADMIN' : 'USER',
        appVersion: 'macro-v12',
        interactionEvidence: (typeof getBookingInteractionEvidence === 'function') ? getBookingInteractionEvidence() : {},
        forensicOpen: (typeof getForensicEventSnapshot === 'function') ? getForensicEventSnapshot() : {}
    };

    try {
        await logBookingAttempt({ ...attemptMeta, result: 'TRY' });

        try {
            await checkBookingGuards(attemptMeta);
        } catch (guardErr) {
            await logBookingAttempt({ ...attemptMeta, result: 'FAIL_GUARD', reason: guardErr && guardErr.message ? guardErr.message : 'GUARD_BLOCK' });
            if (!isAdmin) await maybeAutoBlockUser(actorUid);
            if (document.getElementById('macroMonitorBox') && document.getElementById('macroMonitorBox').style.display !== 'none') {
                loadMacroMonitor();
            }
            throw guardErr;
        }

        await validateDailyReservationLimits(attemptMeta);

        if (!isAdmin) {
            await new Promise(res => setTimeout(res, 1200 + Math.floor(Math.random() * 800)));
        }

        for (const slot of slots) {
            const recurConflict = await hasRecurringConflict(bookingCenter, date, slot.c, slot.t);
            if (recurConflict) {
                await logBookingAttempt({ ...attemptMeta, result: 'FAIL', reason: `${slot.c}코트 ${slot.t}시 정기예약 겹침` });
                if (document.getElementById('macroMonitorBox') && document.getElementById('macroMonitorBox').style.display !== 'none') loadMacroMonitor();
                alert(`${slot.c}코트 ${slot.t}시는 정기 예약과 겹쳐 예약할 수 없습니다.`);
                scheduleLoadDB(0);
                return;
            }
        }

        const dayReservationSnap = await db.collection('reservations')
            .where('center', '==', bookingCenter)
            .where('date', '==', date)
            .get();

        const occupiedMap = new Map();
        dayReservationSnap.forEach(doc => {
            const d = doc.data() || {};
            if (!['PENDING', 'BOOKED', 'BLOCKED'].includes(d.status)) return;
            if (d.court == null || d.time == null) return;
            occupiedMap.set(`${Number(d.court)}_${Number(d.time)}`, { id: doc.id, ...d });
        });

        // 정기예약(recurring)도 점유 슬롯에 포함해야 1시간 틈새 예외가 정확히 동작한다.
        // 예: 일요일 정기예약 사이에 낀 1시간은 reservations에는 없지만 실제로는 양옆이 막힌 상태다.
        await addRecurringOccupiedSlotsToMap(bookingCenter, date, occupiedMap);

        for (const slot of slots) {
            const key = `${slot.c}_${slot.t}`;
            if (occupiedMap.has(key)) {
                await logBookingAttempt({ ...attemptMeta, result: 'FAIL', reason: `${slot.c}코트 ${slot.t}시 이미 예약됨` });
                if (document.getElementById('macroMonitorBox') && document.getElementById('macroMonitorBox').style.display !== 'none') loadMacroMonitor();
                alert(`${slot.c}코트 ${slot.t}:00 자리가 이미 예약되어 있습니다.`);
                scheduleLoadDB(0);
                return;
            }
        }

        validateRequestedSlotPattern(slots, occupiedMap);

        await runBookingTransactionWithRetry(async (transaction) => {
            // [수정] Firestore 트랜잭션 규칙: 모든 read를 먼저 완료한 뒤 write 수행
            // read와 write가 섞이면 "reads must be executed before all writes" 오류 발생

            // 1단계: 모든 슬롯 read 먼저
            const snapshots = [];
            for (const slot of slots) {
                const reservationId = buildSlotLockId(bookingCenter, date, slot.c, slot.t);
                const resRef = db.collection('reservations').doc(reservationId);
                const resSnap = await transaction.get(resRef);
                snapshots.push({ slot, resRef, resSnap });
            }

            // A commit can succeed before its response is lost/rate limited. Only
            // this exact request may recognize its already-saved slots as success.
            if (snapshots.length && snapshots.every(({ resSnap }) => {
                if (!resSnap.exists) return false;
                const existing = resSnap.data() || {};
                return existing.requestId === requestId && existing.uid === actorUid &&
                    existing.paymentUid === uid && existing.status === initialStatus;
            })) return;

            // 2단계: 충돌 체크 (read 결과만 사용, Firestore 접근 없음)
            for (const { slot, resSnap } of snapshots) {
                if (resSnap.exists) {
                    const existingData = resSnap.data() || {};
                    if (['PENDING', 'BOOKED', 'BLOCKED'].includes(existingData.status)) {
                        throw new Error(`${slot.c}코트 ${slot.t}:00 자리가 방금 다른 분의 예약으로 선점되었습니다.`);
                    }
                }
            }

            // 3단계: 모든 write를 마지막에 일괄 처리
            for (const { slot, resRef } of snapshots) {
                transaction.set(resRef, {
                    center: bookingCenter,
                    date,
                    court: slot.c,
                    time: slot.t,
                    name: bkName,
                    phone: bkPhone,
                    status: initialStatus,
                    uid: actorUid,
                    paymentUid: uid,
                    ...(Number.isSafeInteger(unitQuotes[slots.indexOf(slot)])?{unitQuoteWon:unitQuotes[slots.indexOf(slot)]}:{}),
                    ...(stagedTransfer?{transferQuoteWon:Number.isSafeInteger(quoteWon)&&quoteWon>0&&quoteWon<=100000000?quoteWon:null}:{}),
                    ...(uid === "TRANSFER" && !isAdmin && bookingVenueCourts(bookingCenter)>0 && expiryTerms
                        ? { expiryPolicySinceMs: expiryTerms.sinceMs, expiryMinutes: expiryTerms.minutes, expiryConsentRequestId: requestId } : {}),
                    requestId,
                    requestSlotCount: slots.length,
                    requestStartedAtMs,
                    clientId,
                    actorRole: isAdmin ? 'ADMIN' : 'USER',
                    source: 'WEB_APP_V10',
                    appVersion: 'macro-v12',
                    clientCommitAtMs: Date.now(),
                    at: firebase.firestore.FieldValue.serverTimestamp()
                }, { merge: true });
            }
        });

        await logBookingAttempt({ ...attemptMeta, result: 'SUCCESS', elapsedMs: Date.now() - requestStartedAtMs });
        if (!isAdmin) {
            // An auxiliary monitoring failure must not report an already committed
            // reservation as failed or encourage the member to submit it again.
            try { await maybeAutoBlockUser(actorUid); }
            catch (monitorError) { console.warn('예약 저장 후 모니터링 처리 실패:', monitorError); }
        }
        if (document.getElementById('macroMonitorBox') && document.getElementById('macroMonitorBox').style.display !== 'none') loadMacroMonitor();
        const expiryMinutes = bookingResultExpiryMinutes({isAdmin, uid, center:bookingCenter, expiryTerms});
        showSuccessAnimation(expiryMinutes, stagedTransfer, receiptAccount);
        if (expiryLookupUnavailable && !isAdmin && uid === "TRANSFER" && bookingVenueCourts(bookingCenter)>0) {
            showExpiryLookupWarningInReceipt();
        }
        if (expiryMinutes === null && !stagedTransfer) {
            setTimeout(() => {
                alert(isAdmin ? '예약이 완료되었습니다.' : '가예약 신청되었습니다. 입금 확인 후 최종 승인됩니다.');
            }, 800);
        }

        closeModal('modalBook');
        refreshAfterCourtMutation(bookingCenter, date, {phone:bkPhone});
        drawCalendar();

        if(stagedTransfer){
            if(typeof window.refreshMemberDepositBanner==='function')void window.refreshMemberDepositBanner(actorUid,true);
        }else if(!isAdmin) {
            setTimeout(() => {
                if(confirm('가예약이 완료되었습니다.\n관리자에게 예약 내역 승인문자를 보내시겠습니까?')) {
                    void sendSmsToAdmin(bkName, bkPhone, date, courtTimeStr, payMethod, amt, bookingCenter);
                }
            }, 1000);
        }
    } catch(err) {
        try {
            await logBookingAttempt({ ...attemptMeta, result: 'FAIL', reason: err && err.message ? err.message : 'UNKNOWN' });
            if (!isAdmin && !isBookingRateLimitError(err)) await maybeAutoBlockUser(actorUid);
            if (document.getElementById('macroMonitorBox') && document.getElementById('macroMonitorBox').style.display !== 'none') loadMacroMonitor();
        } catch(_) {}
        console.error(err);
        alert(isBookingRateLimitError(err)
            ? '예약 서버 요청이 일시적으로 제한되었습니다. 잠시 후 내 예약에서 신청 여부를 확인한 뒤 다시 시도해주세요.'
            : (err.message || '예약 처리 중 오류가 발생했습니다. 다시 시도해주세요.'));
        scheduleLoadDB(0);
    }
}
