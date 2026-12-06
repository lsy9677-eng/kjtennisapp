(function () {
    'use strict';
    const el = id => document.getElementById(id);
    const fmt = new Intl.DateTimeFormat('ko-KR', {timeZone:'Asia/Seoul',dateStyle:'short',timeStyle:'short'});
    let currentPolicy, busy = false;
    const endpoint = 'https://asia-northeast3-tenniskj.cloudfunctions.net/reservationExpiryAdmin';
    async function call(action, data={}) {
        if (!isAdmin || !auth.currentUser) throw new Error('관리자 계정으로 로그인하세요.');
        if (APP_ENV.mode !== 'production') throw new Error('테스트 환경에서는 운영 서버를 호출하지 않습니다.');
        const token = await auth.currentUser.getIdToken();
        const response = await fetch(endpoint, {method:'POST',cache:'no-store',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify({data:{action,...data}})});
        const payload = await response.json();
        if (!response.ok || payload.error) throw new Error(payload.error?.message || '자동취소 서버에 연결할 수 없습니다.');
        return payload.result;
    }
    function status(message) { el('expiryStatus').textContent = message; }
    function renderPolicy(p) {
        currentPolicy = p;
        el('expiryEnabled').checked = p.enabled;
        el('expiryEnabled').disabled = !p.ready;
        el('expiryMinutes').value = p.minutes;
        el('expirySave').disabled = false;
        status(!p.ready ? '서버 확인이 끝나기 전에는 자동취소를 켤 수 없습니다.' :
            !p.enabled ? '꺼짐. 예약은 자동취소되지 않습니다.' :
            '켜짐 · 적용 시작 '+fmt.format(p.activeSinceMs));
    }
    window.openExpirySettings = async () => {
        if (!isAdmin) return;
        currentPolicy = null;
        el('expiryConfig').hidden = false;
        el('expiryAudit').hidden = true;
        el('expirySave').disabled = true;
        el('expiryEnabled').disabled = true;
        openModal('modalExpiry');
        status('자동취소 설정을 불러오는 중…');
        try { renderPolicy(await call('policy')); }
        catch (e) { status(e.message === 'Failed to fetch' ? '자동취소 서버에 연결할 수 없습니다.' : e.message); }
    };
    window.saveExpirySettings = async () => {
        if (busy || !currentPolicy || !el('expiryMinutes').reportValidity()) return;
        const enabled = el('expiryEnabled').checked;
        const minutes = el('expiryMinutes').valueAsNumber;
        if (enabled && (!currentPolicy.enabled || currentPolicy.minutes !== minutes) &&
            !confirm('저장 이후 들어오는 새 계좌이체 가예약부터 적용합니다. 기한 안에 입금했더라도 관리자가 승인하지 않으면 취소될 수 있습니다. 계속할까요?')) return;
        busy = true;
        el('expirySave').disabled = true;
        try { renderPolicy(await call('save',{enabled,minutes,mode:'unapproved'})); }
        catch(e) { status(e.message); }
        finally { busy=false; el('expirySave').disabled=false; }
    };
    window.openExpiryAudit = async () => {
        if (!isAdmin) return;
        el('expiryConfig').hidden = true;
        el('expiryAudit').hidden = false;
        el('expiryAudit').replaceChildren();
        openModal('modalExpiry');
        status('최근 자동취소 기록을 불러오는 중…');
        try {
            const {entries} = await call('audit');
            status(entries.length ? '최근 자동취소 기록 '+entries.length+'건' : '자동취소 기록이 없습니다.');
            for (const {name,date,slots,canceledAtMs,minutes} of entries) {
                const row=document.createElement('li');
                row.textContent = date+' · '+name+' · '+slots.map(s=>s.court+'코트 '+s.time+'시').join(', ')+
                    ' · 입금 미확인 · '+minutes+'분 경과 · '+(canceledAtMs ? fmt.format(canceledAtMs) : '기록 시각 없음');
                el('expiryAudit').append(row);
            }
        } catch(e) { status(e.message === 'Failed to fetch' ? '자동취소 서버에 연결할 수 없습니다.' : e.message); }
    };
    let observer=new MutationObserver(() => { el('expiryAuditOpen').hidden = !isAdmin; });
    window.addEventListener('DOMContentLoaded',()=> {
        observer.observe(el('view-list'),{attributes:true,attributeFilter:['class','style']});
        el('expiryAuditOpen').hidden = !isAdmin;
    });
}());
