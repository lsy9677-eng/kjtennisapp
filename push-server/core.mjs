import {createHash} from 'node:crypto';
const bookingIdRe=/^[A-Za-z0-9_.:-]{1,200}$/;
const epoch=at=>typeof at?.toMillis==='function'?at.toMillis():0;
export const safeLine=(value,n)=>typeof value==='string'?value.trim().replace(/[\p{Cc}\p{Cf}\s]+/gu,' ').slice(0,n):'';
export const idHash=text=>createHash('sha256').update(text).digest('hex');
export const normalizeSettings=d=>({
    member: d?.member===true,
    admin: d?.admin===true,
    memberSince: Number.isSafeInteger(d?.memberSince)?d.memberSince:0,
    adminSince: Number.isSafeInteger(d?.adminSince)?d.adminSince:0,
    memberNote: safeLine(d?.memberNote,60),
    adminNote: safeLine(d?.adminNote,60),
});
export function changeSettings(old,input,now){
    if(typeof input?.member!=='boolean'||typeof input?.admin!=='boolean'||typeof input?.memberNote!=='string'||
        typeof input?.adminNote!=='string'||input.memberNote.length>60||input.adminNote.length>60) throw Error('Invalid settings');
    const prev=normalizeSettings(old);
    const next=normalizeSettings(input);
    next.memberSince=next.member?(prev.member&&prev.memberSince?prev.memberSince:now):0;
    next.adminSince=next.admin?(prev.admin&&prev.adminSince?prev.adminSince:now):0;
    return next;
}
export function pendingGroup(rows,base,now){
    if(!base||!bookingIdRe.test(base.requestId??'')||!Array.isArray(rows)||!rows.length||rows.length>24||
       base.requestSlotCount!==rows.length||!Number.isSafeInteger(base.requestStartedAtMs)||
       typeof base.uid!=='string'||!base.uid||base.uid.includes('/')||
       base.actorRole!=='USER'||!/^\d{4}-\d{2}-\d{2}$/.test(base.date)||base.center!=='국제'||
       base.status!=='PENDING'||base.paymentUid!=='TRANSFER'||base.source!=='WEB_APP_V10') return null;
    const at=epoch(base.at);
    if(!at||at>now||now-at>1_800_000||Math.abs(at-base.requestStartedAtMs)>900_000) return null;
    const slots=[];
    const seen=new Set();
    for(const {id,d} of rows){
        if(d.requestId!==base.requestId||d.uid!==base.uid||d.date!==base.date||d.requestSlotCount!==rows.length||
           d.actorRole!=='USER'||d.center!=='국제'||d.status!=='PENDING'||d.paymentUid!=='TRANSFER'||
           d.source!=='WEB_APP_V10'||epoch(d.at)!==at||
           !Number.isInteger(d.court)||d.court<1||d.court>8||!Number.isInteger(d.time)||d.time<0||d.time>23||
           id!==[d.center,d.date,d.court,d.time].join('_')||seen.has(id)||
           !(Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00')>now)) return null;
        seen.add(id);
        slots.push({court:d.court,time:d.time});
    }
    slots.sort((a,b)=>a.court-b.court||a.time-b.time);
    const expiryEligible=rows.every(({d})=>d.expiryConsentRequestId===base.requestId&&
        d.expiryPolicySinceMs===base.expiryPolicySinceMs&&d.expiryMinutes===base.expiryMinutes);
    return {at,uid:base.uid,requestId:base.requestId,date:base.date,bookerName:safeLine(base.name,40),
        slotText:[...new Set(slots.map(s=>s.court))].map(c=>c+'코트 '+slots.filter(s=>s.court===c).map(s=>s.time+'시').join(', ')).join(' · '),
        expiryMinutes:expiryEligible?base.expiryMinutes:null,
        expiryPolicySinceMs:expiryEligible?base.expiryPolicySinceMs:null};
}
const dateFmt=new Intl.DateTimeFormat('ko-KR',{timeZone:'Asia/Seoul',month:'long',day:'numeric',hour:'numeric',minute:'2-digit',hourCycle:'h23'});
export function planNotices(group,settings,adminIds,bank,expiry){
    const cfg=normalizeSettings(settings);
    const list=[];
    if(cfg.member&&cfg.memberSince<=group.at)list.push({uid:group.uid,role:'member',note:cfg.memberNote});
    if(cfg.admin&&cfg.adminSince<=group.at)for(const uid of new Set(adminIds)){
        if(uid!==group.uid)list.push({uid,role:'admin',note:cfg.adminNote});
    }
    const minutes=group.expiryMinutes;
    const deadline=expiry?.enabled===true&&epoch(expiry.activeSince)===group.expiryPolicySinceMs&&
        Number.isInteger(minutes)&&minutes>=15&&minutes<=10080&&minutes===expiry.minutes ? group.at+minutes*60_000 : null;
    const details=group.date+' · '+group.slotText;
    const deadlineText=deadline?'승인 기한 '+dateFmt.format(deadline):'';
    const bankLine=[safeLine(bank?.bankName,35),safeLine(bank?.bankAccount,55)].filter(Boolean);
    return list.map(d=>({
        uid:d.uid,role:d.role,date:group.date,slotText:group.slotText,
        id:idHash('booking-received:'+group.requestId+':'+d.uid), bookingAt:group.at, deadline,
        title:d.role==='admin'?'국제테니스장 새 가예약':'국제테니스장 가예약 접수',
        body:[details,d.role==='admin'&&group.bookerName?'예약자: '+group.bookerName:'',deadlineText,d.note].filter(Boolean).join('\n').slice(0,240),
        lockedScreenBody: [details,deadlineText].filter(Boolean).join(' · ').slice(0,160),
        bank:d.role==='member'&&bankLine.length===2 ? bankLine.join(' ') : '',
    }));
}
