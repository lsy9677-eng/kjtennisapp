/* Effective venue policy. Missing/shared entries retain the existing global settings. */
function getVenuePolicy(center) {
    const global = {
        mode: 'shared',
        prices: typeof prices !== 'undefined' ? prices : [[5000,5000],[10000,10000],[5000,5000],[10000,10000]],
        dayPrice: Number(window.dayPrice ?? 5000), nightPrice: Number(window.nightPrice ?? 10000),
        nightStartHour: Number(window.nightStartHour ?? 19),
        dayStartHour: Number(window.dayStartHour ?? 6),
        seasonalPricing: Array.isArray(window.seasonalPricings) ? window.seasonalPricings : [],
        bankName: typeof bankName !== 'undefined' ? bankName : '',
        bankAccount: typeof bankAccount !== 'undefined' ? bankAccount : '',
        adminPhone: typeof admPh !== 'undefined' ? admPh : '',
        useCardPay: typeof useCardPay !== 'undefined' && useCardPay === true
    };
    const id = center || (typeof currentCenter !== 'undefined' ? currentCenter : '');
    const entry = window.venuePolicies && Object.prototype.hasOwnProperty.call(window.venuePolicies,id)
        ? window.venuePolicies[id] : null;
    let policy=global;
    if (entry?.mode === 'custom') {
        if (!validateVenuePolicy(entry)) throw new Error('구장별 운영 설정이 올바르지 않습니다. 관리자에게 문의해 주세요.');
        policy={ ...global, ...entry, prices: Array.from({length:4}, (_,i) => entry.prices.slice(i*2,i*2+2)) };
    }
    const contacts=window.venueContactPhones;
    if(contacts&&Object.prototype.hasOwnProperty.call(contacts,id)){
        const entry=contacts[id];
        policy={...policy,adminPhone:entry?.mode==='shared'?global.adminPhone:entry?.mode==='custom'?normalizeVenuePhone(entry.phone):''};
    }
    // Separate account routing from shared/custom pricing and operating hours.
    const accountMap=window.venueBankAccounts;
    const account=accountMap && Object.prototype.hasOwnProperty.call(accountMap,id)?accountMap[id]:null;
    if (account && validVenueBankAccount(account)) return {...policy,bankName:account.bankName,bankAccount:account.bankAccount};
    // Never fall back to the international account for another venue.
    if ((accountMap&&Object.prototype.hasOwnProperty.call(accountMap,id)) || (id !== '국제' && policy.mode !== 'custom')) return {...policy,bankName:'입금계좌 설정 확인 필요',bankAccount:''};
    return policy;
}
function normalizeVenuePhone(value) {
    if(typeof value!=='string'||!/^[0-9 -]+$/.test(value))return '';
    const phone=value.replace(/[ -]/g,'');
    return /^01[016789][0-9]{7,8}$/.test(phone)&&!/^0100+$/.test(phone)?phone:'';
}
function validVenueBankAccount(account) {
    return !!account && typeof account.bankName==='string' && account.bankName.trim().length>0 && account.bankName.length<=120 &&
        typeof account.bankAccount==='string' && /^[0-9-]{8,30}$/.test(account.bankAccount) &&
        account.bankAccount.replace(/-/g,'').length>=8;
}
function validateVenuePolicy(policy) {
    if (!policy || policy.mode === 'shared') return !!policy && policy.mode === 'shared';
    const amount = value => Number.isSafeInteger(value) && value >= 0 && value <= 10000000;
    const hour = value => Number.isInteger(value) && value >= 0 && value <= 23;
    const string = value => typeof value === 'string' && value.length <= 120;
    return policy.mode === 'custom' && Array.isArray(policy.prices) && policy.prices.length === 8 &&
        policy.prices.every(amount) && amount(policy.dayPrice) && amount(policy.nightPrice) &&
        hour(policy.dayStartHour) && hour(policy.nightStartHour) && policy.dayStartHour < policy.nightStartHour &&
        string(policy.bankName) && string(policy.bankAccount) && string(policy.adminPhone) &&
        !!policy.bankName.trim() && !!policy.bankAccount.trim() && !!policy.adminPhone.trim() &&
        typeof policy.useCardPay === 'boolean' && Array.isArray(policy.seasonalPricing) &&
        policy.seasonalPricing.every(item => item && typeof item.start === 'string' && typeof item.end === 'string' &&
            /^\d{4}-\d{2}-\d{2}$/.test(item.start) && /^\d{4}-\d{2}-\d{2}$/.test(item.end) &&
            item.start <= item.end && amount(item.dayPrice) && amount(item.nightPrice) && hour(item.nightStart));
}
function syncVenuePaymentDisplay() {
    const bankEl = document.getElementById('dispBank'), accEl = document.getElementById('dispAcc');
    try {
        const policy = getVenuePolicy();
        if (bankEl) bankEl.textContent = policy.bankName;
        if (accEl) accEl.textContent = policy.bankAccount;
    } catch(err) {
        if (bankEl) bankEl.textContent = '구장 설정 확인 필요';
        if (accEl) accEl.textContent = '';
    }
}
function canEditVenuePolicy(center) {
    return (typeof hasDeveloperAccess === 'function' && hasDeveloperAccess()) ||
        (typeof canManageVenue === 'function' && canManageVenue(center));
}
function syncSharedPolicyControls() {
    if (typeof canManageSharedAdministration !== 'function') return;
    const allowed = canManageSharedAdministration();
    for (const id of ['setUseCard','setPw','setAdminName','admPhone','setBank','setAcc']) {
        const input = document.getElementById(id);
        const row = input?.closest('.inp-row');
        if (row) row.hidden = !allowed;
        if (input) input.disabled = !allowed;
    }
    const table = document.querySelector('#modalSet .tbl-set');
    if (table) table.hidden = !allowed;
    const seasonal = document.getElementById('btnTogglePriceSettings')?.parentElement;
    if (seasonal) seasonal.hidden = !allowed;
    const save = document.getElementById('btnSaveSet');
    if (save) { save.hidden = !allowed; save.disabled = !allowed; }
}
function renderVenuePolicySettings() {
    syncSharedPolicyControls();
    const host = document.querySelector('#modalSet .modal-win');
    if (!host) return;
    let panel = document.getElementById('venuePolicyPanel');
    if (!panel) {
        panel = document.createElement('section');
        panel.id = 'venuePolicyPanel';
        panel.className = 'center-settings-panel';
        panel.innerHTML = '<h3>구장별 운영 설정</h3><p>공통 사용 또는 구장별 설정을 선택합니다. 구장 공개 여부는 변경되지 않습니다.</p><div class="inp-row"><label for="vpCenter">구장</label><select id="vpCenter"></select></div><div class="inp-row"><label for="vpMode">운영 방식</label><select id="vpMode"><option value="shared">공통 설정 사용</option><option value="custom">구장별 별도 설정</option></select></div><div id="vpFields"></div><p id="vpStatus" role="status"></p><button id="vpSave" type="button" class="btn-full bg-blue">이 구장 설정 저장</button>';
        const anchor = document.getElementById('setAcc');
        const row = anchor && anchor.closest('.inp-row');
        if (row) row.after(panel); else host.append(panel);
    }
    const ids = Object.keys(CENTERS).filter(canEditVenuePolicy);
    panel.hidden = !ids.length;
    if (!ids.length) return;
    const centerEl = document.getElementById('vpCenter');
    const modeEl = document.getElementById('vpMode');
    const fields = document.getElementById('vpFields');
    const save = document.getElementById('vpSave');
    const status = document.getElementById('vpStatus');
    const previous = centerEl.value;
    centerEl.replaceChildren(...ids.map(id => { const option = document.createElement('option'); option.value = id; option.textContent = CENTERS[id].name; return option; }));
    centerEl.value = ids.includes(previous) ? previous : ids.includes(currentCenter) ? currentCenter : ids[0];
    function refresh() {
        status.textContent = '';
        try {
            const policy = getVenuePolicy(centerEl.value);
            modeEl.value = policy.mode;
            fields.replaceChildren();
            function field(id,label,value,type='text') {
                const row=document.createElement('div'); row.className='inp-row';
                const lab=document.createElement('label'); lab.htmlFor=id; lab.textContent=label;
                const input=document.createElement('input'); input.id=id; input.type=type;
                if(type==='checkbox') input.checked=value; else input.value=value;
                if(type==='number') {input.min='0';input.max='10000000';input.step='1';}
                row.append(lab,input);fields.append(row);
            }
            ['평일 주간','평일 야간','주말 주간','주말 야간'].forEach((label,i) => {
                field('vpPrice'+i,label+' 이용료 (원)',policy.prices[i][0],'number');
            });
            field('vpDayHour','주간 시작 시각 (0~23)',policy.dayStartHour,'number');
            field('vpNightHour','야간 시작 시각 (0~23)',policy.nightStartHour,'number');
            field('vpBank','입금 은행명',policy.bankName);field('vpAccount','입금 계좌번호',policy.bankAccount);
            if (window.venueBankAccounts?.[centerEl.value]) {
                document.getElementById('vpBank').readOnly=true;
                document.getElementById('vpAccount').readOnly=true;
                const note=document.createElement('p');note.textContent='입금계좌는 별도의 구장별 계좌 설정을 사용합니다.';fields.append(note);
            }
            field('vpPhone','관리자 연락처',policy.adminPhone);
            if(window.venueContactPhones?.[centerEl.value]){document.getElementById('vpPhone').readOnly=true;const note=document.createElement('p');note.textContent='관리자 연락처는 별도의 구장별 문자 연락처 설정을 사용합니다.';fields.append(note);}
            field('vpCard','공통 카드결제 시스템 이용',policy.useCardPay,'checkbox');
            const hint=document.createElement('p');hint.textContent='별도 설정은 입력한 구장 요금으로 적용합니다. 공통 계절별 요금은 적용하지 않습니다.';
            fields.append(hint);
            fields.hidden = modeEl.value !== 'custom';
            save.disabled=false;
        } catch(err) { status.textContent=err.message+' 공통 설정으로 되돌릴 수 있습니다.'; modeEl.value='shared';fields.replaceChildren();fields.hidden=true;save.disabled=false; }
    }
    centerEl.onchange = refresh;
    modeEl.onchange = () => { fields.hidden = modeEl.value !== 'custom'; save.disabled = modeEl.value === 'custom' && !fields.children.length; };
    save.onclick = async () => {
        const center=centerEl.value;
        if (!canEditVenuePolicy(center)) return;
        const value=id => document.getElementById(id).value.trim();
        const num=id => value(id)==='' ? NaN : Number(value(id));
        let policy={mode:'shared'};
        if(modeEl.value==='custom') {
            const currentPrices=Array.from({length:4},(_,i)=>num('vpPrice'+i));
            policy={mode:'custom',prices:currentPrices.flatMap(n=>[n,n]),
                dayPrice:currentPrices[0],nightPrice:currentPrices[1],
                dayStartHour:num('vpDayHour'),nightStartHour:num('vpNightHour'),
                seasonalPricing:[],bankName:value('vpBank'),bankAccount:value('vpAccount'),
                adminPhone:value('vpPhone'),useCardPay:document.getElementById('vpCard').checked};
        }
        if(!validateVenuePolicy(policy)) {status.textContent='금액·시간·계좌·연락처를 모두 확인해 주세요.';return;}
        if(!confirm(CENTERS[center].name+' 운영 설정을 '+(policy.mode==='shared'?'공통 사용':'구장별 별도 설정')+'으로 저장할까요?')) return;
        save.disabled=true;status.textContent='저장 중…';
        try {
            await db.collection('settings').doc('global').update(new firebase.firestore.FieldPath('venuePolicies',center),policy);
            window.venuePolicies={...(window.venuePolicies||{}),[center]:policy};
            if(typeof _configCache!=='undefined') {_configCache=null;_configCacheTs=0;}
            syncVenuePaymentDisplay();status.textContent='저장 완료';
        } catch(err) {status.textContent='저장 실패: '+err.message;}
        finally {save.disabled=false;}
    };
    refresh();
    renderVenueBankAccountSettings(panel);
    renderVenueContactSettings(panel);
}
function renderVenueBankAccountSettings(anchor) {
    let panel=document.getElementById('venueBankAccountPanel');
    const allowed=typeof canManageSharedAdministration==='function'&&canManageSharedAdministration();
    if(!panel&&allowed){
        panel=document.createElement('section');panel.id='venueBankAccountPanel';panel.className='center-settings-panel';
        panel.innerHTML='<h3>구장별 입금계좌</h3><p>요금과 운영시간은 변경하지 않고 구장별 계좌만 따로 저장합니다. 예금주까지 은행명에 표시합니다.</p><div class="inp-row"><label for="vbaCenter">대상 구장</label><select id="vbaCenter"></select></div><div class="inp-row"><label for="vbaBank">은행 / 예금주</label><input id="vbaBank" maxlength="120"></div><div class="inp-row"><label for="vbaAccount">계좌번호</label><input id="vbaAccount" maxlength="30" inputmode="tel"></div><p id="vbaStatus" role="status"></p><button type="button" class="btn-full bg-blue" id="vbaSave">구장 계좌 저장</button>';
        anchor.after(panel);
    }
    if(!panel)return;
    panel.hidden=!allowed;if(!allowed)return;
    const sel=document.getElementById('vbaCenter'), bank=document.getElementById('vbaBank'), acc=document.getElementById('vbaAccount'), save=document.getElementById('vbaSave'),status=document.getElementById('vbaStatus');
    const previous=sel.value;
    sel.replaceChildren(...Object.keys(CENTERS).map(id=>{const o=document.createElement('option');o.value=id;o.textContent=CENTERS[id].name;return o;}));
    sel.value=Object.keys(CENTERS).includes(previous)?previous:currentCenter;
    const refresh=()=>{const p=getVenuePolicy(sel.value);bank.value=p.bankAccount?p.bankName:'';acc.value=p.bankAccount;status.textContent='';};
    sel.onchange=refresh;refresh();
    save.onclick=async()=>{
        if(!canManageSharedAdministration())return;
        const id=sel.value, candidate={bankName:bank.value.trim(),bankAccount:acc.value.trim()};
        if(!validVenueBankAccount(candidate)){status.textContent='은행, 예금주 및 계좌번호를 확인해 주세요.';return;}
        if(!confirm(CENTERS[id].name+' 입금계좌를 '+candidate.bankName+' '+candidate.bankAccount+' 으로 변경하시겠습니까?'))return;
        save.disabled=true;sel.disabled=true;status.textContent='저장 중…';
        try{
            const ref=db.collection('settings').doc('global');
            await db.runTransaction(async tx=>{
                const snap=await tx.get(ref), map=snap.data()?.venueBankAccounts||{};
                if(Object.entries(map).some(([other,a])=>other!==id&&a?.bankAccount?.replace(/-/g,'')===candidate.bankAccount.replace(/-/g,'')))throw new Error('다른 구장에 등록된 계좌입니다.');
                tx.update(ref,new firebase.firestore.FieldPath('venueBankAccounts',id),candidate);
            });
            await loadConfig(true);syncVenuePaymentDisplay();status.textContent='저장 완료';
        }catch(err){status.textContent='저장 실패: '+err.message;}
        finally{save.disabled=false;sel.disabled=false;}
    };
}

function renderVenueContactSettings(anchor) {
    let panel=document.getElementById('venueContactPanel');
    const allowed=typeof canManageSharedAdministration==='function'&&canManageSharedAdministration();
    if(!panel&&allowed){
        panel=document.createElement('section');panel.id='venueContactPanel';panel.className='center-settings-panel';
        panel.innerHTML='<h3>구장별 관리자 문자 연락처</h3><p>공통 번호를 유지하거나 구장별로 다른 번호를 지정합니다. 회원의 문자 앱을 열며 자동 발송하지 않습니다.</p><div class="inp-row"><label for="vcpCenter">대상 구장</label><select id="vcpCenter"></select></div><div class="inp-row"><label for="vcpMode">연락처 방식</label><select id="vcpMode"><option value="shared">공통 번호 사용</option><option value="custom">구장별 번호 사용</option></select></div><div class="inp-row"><label for="vcpPhone">휴대전화 번호</label><input id="vcpPhone" maxlength="20" inputmode="tel"></div><p id="vcpStatus" role="status"></p><button type="button" class="btn-full bg-blue" id="vcpSave">구장 연락처 저장</button>';
        anchor.after(panel);
    }
    if(!panel)return;
    panel.hidden=!allowed;if(!allowed)return;
    const sel=document.getElementById('vcpCenter'),mode=document.getElementById('vcpMode'),phone=document.getElementById('vcpPhone'),save=document.getElementById('vcpSave'),status=document.getElementById('vcpStatus');
    const previous=sel.value;
    sel.replaceChildren(...Object.keys(CENTERS).map(id=>{const o=document.createElement('option');o.value=id;o.textContent=CENTERS[id].name;return o;}));
    sel.value=Object.keys(CENTERS).includes(previous)?previous:currentCenter;
    const fill=()=>{const custom=window.venueContactPhones?.[sel.value],legacy=window.venuePolicies?.[sel.value];mode.value=custom?.mode==='custom'||(!custom&&legacy?.mode==='custom')?'custom':'shared';phone.value=mode.value==='custom'?(custom?.phone||legacy?.adminPhone||''):admPh;phone.disabled=mode.value==='shared';status.textContent='';};
    sel.onchange=fill;mode.onchange=()=>{phone.disabled=mode.value==='shared';if(phone.disabled)phone.value=admPh;};fill();
    save.onclick=async()=>{
        if(!canManageSharedAdministration())return;
        const id=sel.value,candidate=mode.value==='shared'?{mode:'shared'}:{mode:'custom',phone:normalizeVenuePhone(phone.value)};
        if(candidate.mode==='custom'&&!candidate.phone){status.textContent='올바른 휴대전화 번호를 입력해 주세요.';return;}
        if(!confirm(CENTERS[id].name+' 문자 연락처를 '+(candidate.mode==='shared'?'공통 번호':candidate.phone)+'로 저장할까요?'))return;
        save.disabled=true;sel.disabled=true;status.textContent='저장 중…';
        try{await db.collection('settings').doc('global').update(new firebase.firestore.FieldPath('venueContactPhones',id),candidate);await loadConfig(true);status.textContent='저장 완료';}
        catch(err){status.textContent='저장 실패: '+err.message;}
        finally{save.disabled=false;sel.disabled=false;}
    };
}
