(function () {
    'use strict';
    const el = id => document.getElementById(id);
    const fmt = new Intl.DateTimeFormat('ko-KR', {timeZone:'Asia/Seoul',dateStyle:'short',timeStyle:'short'});
    let currentPolicy, pending, busy = false, viewVersion = 0,selectedCenter='국제';
    const endpoint = 'https://asia-northeast3-tenniskj.cloudfunctions.net/reservationExpiryAdmin';
    async function call(action, data={}) {
        if (!isAdmin || !auth.currentUser) throw new Error('관리자 계정으로 로그인하세요.');
        if (APP_ENV.mode !== 'production') throw new Error('테스트 환경에서는 운영 서버를 호출하지 않습니다.');
        const token = await auth.currentUser.getIdToken();
        const response = await fetch(endpoint, {method:'POST',cache:'no-store',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify({data:{action,center:selectedCenter,...data}})});
        const payload = await response.json();
        if (!response.ok || payload.error) throw new Error(payload.error?.message || '자동취소 서버에 연결할 수 없습니다.');
        return payload.result;
    }
    function status(message, state='') {
        el('expiryStatus').textContent = message;
        el('expiryStatus').dataset.state = state;
    }
    function syncControls() {
        const enabled = el('expiryEnabled').checked;
        const shared=selectedCenter!=='국제'&&el('venueExpiryMode')?.value==='shared';
        const confirming = !el('expiryConfirm').hidden;
        el('expiryMode').disabled = busy || !currentPolicy || shared;
        el('expiryDisabled').disabled=shared||busy;
        el('expiryEnabled').disabled = !currentPolicy?.ready || shared;
        el('expiryDeadline').hidden = !enabled;
        el('expiryMinutes').disabled = !enabled || busy || shared;
        el('expirySave').disabled = busy || !currentPolicy;
        el('expiryClose').disabled = busy;
        el('expiryClose').hidden = confirming;
    }
    function renderPolicy(p, saved=false) {
        currentPolicy = p;
        el('expiryEnabled').checked = p.enabled;
        el('expiryDisabled').checked = !p.enabled;
        el('expiryMinutes').value = p.minutes;
        if(el('venueExpiryMode'))el('venueExpiryMode').value=p.policyMode==='custom'?'custom':'shared';
        syncControls();
        const message = !p.ready ? '서버 확인이 끝나기 전에는 자동취소를 켤 수 없습니다.' :
            !p.enabled ? '사용 안 함 · 예약이 자동취소되지 않습니다.' :
            '사용 중 · 승인 기한 ' + p.minutes + '분 · 적용 시작 ' + fmt.format(p.activeSinceMs);
        status((saved ? '저장 완료. ' : '현재: ') + message, p.enabled ? 'on' : 'off');
    }
    function showView(audit,venue) {
        const dialog = el('modalExpiry');
        const version = ++viewVersion;
        pending = null;
        currentPolicy = null;
        el('expiryConfig').hidden = audit;
        el('expiryConfirm').hidden = true;
        el('expiryAudit').hidden = !audit;
        selectedCenter=venue||(typeof currentCenter!=='undefined'?currentCenter:'국제');
        el('expiryTitle').textContent = selectedCenter+' · '+(audit ? '자동취소 기록' : '미입금 자동취소');
        let chooser=el('venueExpiryChooser');
        if(!chooser){
            chooser=document.createElement('div');chooser.id='venueExpiryChooser';
            const label=document.createElement('label');label.htmlFor='venueExpiryMode';label.textContent='자동취소 운영 방식';
            const select=document.createElement('select');select.id='venueExpiryMode';
            for(const [value,text] of [['shared','공통 기한 사용'],['custom','이 구장 별도 기한']]){
                const option=document.createElement('option');option.value=value;option.textContent=text;select.append(option);
            }
            select.onchange=syncControls;chooser.append(label,select);el('expiryConfig').prepend(chooser);
        }
        chooser.hidden=selectedCenter==='국제'||audit;
        el('expiryDisabled').checked = true;
        syncControls();
        if (!dialog.open) dialog.showModal();
        el('expiryTitle').focus();
        return version;
    }
    function showError(e) {
        status(e.message === 'Failed to fetch' ? '자동취소 서버에 연결할 수 없습니다.' : e.message, 'error');
    }
    window.openExpirySettings = async () => {
        if (!isAdmin || busy) return;
        const version = showView(false);
        status('자동취소 설정을 불러오는 중…');
        try {
            const policy = await call('policy');
            if (viewVersion === version) renderPolicy(policy);
        } catch (e) { if (viewVersion === version) showError(e); }
    };
    function reviewSave() {
        if (busy || !currentPolicy) return;
        const policyMode=selectedCenter==='국제'?'global':el('venueExpiryMode').value;
        if(policyMode==='shared')return save({enabled:currentPolicy.enabled,minutes:currentPolicy.minutes,policyMode});
        const enabled = el('expiryEnabled').checked;
        if (enabled && (!currentPolicy.ready || !el('expiryMinutes').reportValidity())) return;
        const minutes = enabled ? el('expiryMinutes').valueAsNumber : currentPolicy.minutes;
        if (!enabled || (currentPolicy.enabled && currentPolicy.minutes === minutes)) {
            return save({enabled, minutes,policyMode});
        }
        pending = {enabled, minutes,policyMode};
        el('expiryConfig').hidden = true;
        el('expiryConfirm').hidden = false;
        el('expiryConfirmSummary').textContent = '자동취소 사용 · 예약 후 ' + minutes + '분 이내 승인';
        syncControls();
        el('expiryBack').focus();
    }
    function backFromReview() {
        pending = null;
        el('expiryConfirm').hidden = true;
        el('expiryConfig').hidden = false;
        syncControls();
        el('expirySave').focus();
    }
    async function save(selection) {
        if (busy) return;
        busy = true;
        if (pending) backFromReview();
        syncControls();
        status('설정을 저장하는 중…');
        try { renderPolicy(await call('save',{...selection,mode:'unapproved'}),true); }
        catch (e) { showError(e); }
        finally { busy=false; syncControls(); }
    }
    window.openExpiryAudit = async (venue) => {
        if (!isAdmin || busy) return;
        if(typeof venue!=='string')venue=undefined;
        if(venue&&typeof canManageVenue==='function'&&!canManageVenue(venue))return;
        const version = showView(true,venue);
        el('expiryAudit').replaceChildren();
        status('최근 자동취소 기록을 불러오는 중…');
        try {
            const {entries} = await call('audit');
            if (viewVersion !== version) return;
            status(entries.length ? '최근 자동취소 기록 '+entries.length+'건' : '자동취소 기록이 없습니다.');
            for (const {name,date,slots,canceledAtMs,minutes} of entries) {
                const row=document.createElement('li');
                row.textContent = date+' · '+name+' · '+slots.map(s=>s.court+'코트 '+s.time+'시').join(', ')+
                    ' · 입금 미확인 · '+minutes+'분 경과 · '+(canceledAtMs ? fmt.format(canceledAtMs) : '기록 시각 없음');
                el('expiryAudit').append(row);
            }
        } catch(e) { if (viewVersion === version) showError(e); }
    };
    let observer=new MutationObserver(() => { el('expiryAuditOpen').hidden = !isAdmin; });
    window.addEventListener('DOMContentLoaded',()=> {
        observer.observe(el('view-list'),{attributes:true,attributeFilter:['class','style']});
        el('expiryAuditOpen').hidden = !isAdmin;
        const dialog = el('modalExpiry');
        el('expiryMode').addEventListener('change', syncControls);
        el('expirySave').addEventListener('click', reviewSave);
        el('expiryBack').addEventListener('click', backFromReview);
        el('expiryApply').addEventListener('click', () => { if (pending) save(pending); });
        el('expiryClose').addEventListener('click', () => { if (!busy) dialog.close(); });
        dialog.addEventListener('cancel', event => {
            if (busy || pending) {
                event.preventDefault();
                if (pending) backFromReview();
            }
        });
        dialog.addEventListener('close', () => { ++viewVersion; pending = null; });
    });
}());
