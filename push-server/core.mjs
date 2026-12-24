import {createHash} from 'node:crypto';
export const VENUE_COURTS=Object.freeze({'국제':8,'능동':8,'동부':7,'원도심':4});
export const knownVenue=center=>typeof center==='string'&&Object.hasOwn(VENUE_COURTS,center);
export const venueName=center=>({'국제':'국제테니스장','능동':'능동테니스장','동부':'동부테니스장','원도심':'원도심테니스장'})[center??'국제']||'테니스장';
export function validVenueSlotId(id){
    if(typeof id!=='string')return false;
    const m=/^(국제|능동|동부|원도심)_([0-9]{4}-[0-9]{2}-[0-9]{2})_([1-8])_([0-9]|1[0-9]|2[0-3])$/.exec(id);
    return !!m&&Number(m[3])<=VENUE_COURTS[m[1]]&&Number.isFinite(Date.parse(m[2]+'T00:00:00+09:00'));
}
export const venueForSlotId=id=>validVenueSlotId(id)?id.split('_')[0]:null;
export function managedVenueIds(profile,developer=false){
    if(profile?.isAdmin!==true)return [];
    if(developer)return Object.keys(VENUE_COURTS);
    if(!Object.hasOwn(profile,'managedCenters'))return ['국제'];
    return Array.isArray(profile.managedCenters)?[...new Set(profile.managedCenters.filter(knownVenue))]:[];
}
export function bankForVenue(global,center){
    if(!knownVenue(center))return null;
    const valid=a=>!!a&&typeof a.bankName==='string'&&a.bankName.trim().length>0&&a.bankName.length<=120&&
        typeof a.bankAccount==='string'&&/^[0-9-]{8,30}$/.test(a.bankAccount)&&a.bankAccount.replace(/-/g,'').length>=8;
    const map=global?.venueBankAccounts;
    if(map&&Object.hasOwn(map,center))return valid(map[center])?{bankName:map[center].bankName,bankAccount:map[center].bankAccount}:null;
    const p=global?.venuePolicies?.[center];
    const candidate=p?.mode==='custom'?p:center==='국제'?global:null;
    return valid(candidate)?{bankName:candidate.bankName,bankAccount:candidate.bankAccount}:null;
}
// Render historical received notices using the currently configured correct venue.
export function bankForReceivedNotice(item,global){
    if(item?.role!=='member'||item.kind!=='received')return '';
    const bank=bankForVenue(global,item.center||'국제');
    return bank?[safeLine(bank.bankName,120),safeLine(bank.bankAccount,55)].join(' '):'';
}
const venueSlotOk=(center,court,time)=>knownVenue(center)&&Number.isInteger(court)&&court>=1&&court<=VENUE_COURTS[center]&&Number.isInteger(time)&&time>=0&&time<=23;
const venueDetail=(center,date,text)=>date+' · '+(center&&center!=='국제'?venueName(center)+' · ':'')+text;
export function effectiveExpiryPolicy(shared,local){
    if(local?.policyMode==='custom')return local;
    if(!shared)return null;
    const selected=local?.selectedAt;
    const since=typeof selected?.toMillis==='function'&&(!shared.activeSince||selected.toMillis()>shared.activeSince.toMillis())?selected:shared.activeSince;
    return {...shared,activeSince:since};
}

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
       base.actorRole!=='USER'||!/^\d{4}-\d{2}-\d{2}$/.test(base.date)||!knownVenue(base.center)||
       base.status!=='PENDING'||base.paymentUid!=='TRANSFER'||base.source!=='WEB_APP_V10') return null;
    const at=epoch(base.at);
    if(!at||at>now||now-at>1_800_000||Math.abs(at-base.requestStartedAtMs)>900_000) return null;
    const slots=[];
    const seen=new Set();
    for(const {id,d} of rows){
        if(d.requestId!==base.requestId||d.uid!==base.uid||d.date!==base.date||d.requestSlotCount!==rows.length||
           d.actorRole!=='USER'||d.center!==base.center||d.status!=='PENDING'||d.paymentUid!=='TRANSFER'||
           d.source!=='WEB_APP_V10'||epoch(d.at)!==at||
           !venueSlotOk(d.center,d.court,d.time)||
           id!==[d.center,d.date,d.court,d.time].join('_')||seen.has(id)||
           !(Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00')>now)) return null;
        seen.add(id);
        slots.push({court:d.court,time:d.time});
    }
    slots.sort((a,b)=>a.court-b.court||a.time-b.time);
    const expiryEligible=rows.every(({d})=>d.expiryConsentRequestId===base.requestId&&
        d.expiryPolicySinceMs===base.expiryPolicySinceMs&&d.expiryMinutes===base.expiryMinutes);
    return {at,uid:base.uid,requestId:base.requestId,date:base.date,center:base.center,bookerName:safeLine(base.name,40),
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
    const details=venueDetail(group.center,group.date,group.slotText);
    const deadlineText=deadline?'승인 기한 '+dateFmt.format(deadline):'';
    const bankLine=[safeLine(bank?.bankName,35),safeLine(bank?.bankAccount,55)].filter(Boolean);
    return list.map(d=>({
        uid:d.uid,role:d.role,kind:'received',requestId:group.requestId,ownerUid:group.uid,date:group.date,center:group.center||'국제',slotText:group.slotText,
        id:idHash('booking-received:'+group.requestId+':'+d.uid), bookingAt:group.at, deadline,
        title:venueName(group.center)+(d.role==='admin'?' 새 가예약':' 가예약 접수'),
        body:[details,d.role==='admin'&&group.bookerName?'예약자: '+group.bookerName:'',deadlineText,d.note].filter(Boolean).join('\n').slice(0,240),
        lockedScreenBody: [d.role==='admin'&&group.bookerName?'예약자: '+group.bookerName:'',details,deadlineText].filter(Boolean).join(' · ').slice(0,160),
        bank:d.role==='member'&&bankLine.length===2 ? bankLine.join(' ') : '',
    }));
}

const isoDate=d=>typeof d==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(d);
const slotOk=(s,center=s?.center)=>venueSlotOk(center,s?.court,s?.time);
const userIdOK=id=>typeof id==='string'&&id.length>0&&id.length<=128&&!id.includes('/')&&id!=='guest';
const slotLabel=slots=>[...new Set(slots.map(s=>s.court))].sort((a,b)=>a-b).map(c=>c+'코트 '+slots.filter(s=>s.court===c).map(s=>s.time).sort((a,b)=>a-b).map(t=>t+'시').join(', ')).join(' · ');
export function cancellationSlot(d,id,at){
    if(!knownVenue(d?.center)||!['PENDING','BOOKED'].includes(d.status)||!userIdOK(d.uid)||
       !isoDate(d.date)||!slotOk(d)||id!==[d.center,d.date,d.court,d.time].join('_')||
       !Number.isFinite(at)||Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00')+3600000<=at)return null;
    return {uid:d.uid,name:d.name,date:d.date,center:d.center,at,status:d.status,slots:[{court:d.court,time:d.time}]};
}
export function expiryCancellation(d){
    const at=epoch(d?.canceledAt);
    if(!at||!knownVenue(d.center)||d.reason!=='UNCONFIRMED_BANK_TRANSFER_TIMEOUT'||!bookingIdRe.test(d.requestId??'')||
       !userIdOK(d.uid)||!isoDate(d.date)||!Array.isArray(d.slots)||!d.slots.length||d.slots.length>24||!d.slots.every(slot=>slotOk(slot,d.center)))return null;
    return {uid:d.uid,name:d.name,date:d.date,center:d.center,at,status:'PENDING',slots:d.slots,expired:true};
}
// Old and unset profiles keep receiving processing notices.
export const adminProcessingEnabled=profile=>profile?.adminProcessingNotices!==false;
const clockOk=v=>typeof v==='string'&&/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(v);
export function parseQuietHours(value){
    if(typeof value?.enabled!=='boolean'||!clockOk(value.start)||!clockOk(value.end)||value.start===value.end)return null;
    return {enabled:value.enabled,start:value.start,end:value.end};
}
export const quietHoursFrom=profile=>parseQuietHours(profile?.adminQuietHours)??{enabled:false,start:'22:00',end:'07:00'};
export function isQuietAt(profile,at){
    const {enabled,start,end}=quietHoursFrom(profile);
    if(!enabled||!Number.isFinite(at))return false;
    const clock=new Date(at+9*3600000).toISOString().slice(11,16);
    return start<end?clock>=start&&clock<end:clock>=start||clock<end;
}
export function planCancellation(event,key,settings,adminIds){
    const cfg=normalizeSettings(settings);
    const recipients=[];
    if(cfg.member&&cfg.memberSince<=event.at)recipients.push([event.uid,'member']);
    if(cfg.admin&&cfg.adminSince<=event.at)for(const uid of new Set(adminIds))if(uid!==event.uid)recipients.push([uid,'admin']);
    const title=venueName(event.center)+' '+(event.expired?'가예약 자동취소':event.status==='PENDING'?'가예약 취소':'예약 취소');
    const details=venueDetail(event.center,event.date,slotLabel(event.slots));
    const reason=event.expired?'승인 기한이 지나 자동취소되었습니다.':'예약 취소가 처리되었습니다.';
    const name=safeLine(event.name,40);
    return recipients.map(([uid,role])=>{
        const who=role==='admin'&&name?'예약자: '+name:'';
        return {uid,role,kind:'canceled',center:event.center||'국제',...(event.expired?{expiry:true}:{}),id:idHash('booking-canceled:'+key+':'+uid),bookingAt:event.at,title,bank:'',
            body:[who,details,reason].filter(Boolean).join('\n').slice(0,240),
            lockedScreenBody:[who,details,reason].filter(Boolean).join(' · ').slice(0,160)};
    });
}
// Build notices at the operation level, while keeping each member's
// receipt restricted to their own canceled hours.
const cancelRange=(list)=>{
    const hours=[...new Set(list)].sort((a,b)=>a-b), parts=[];
    for(let i=0;i<hours.length;){
        const start=hours[i];let end=start+1;
        while(++i<hours.length&&hours[i]===end)end++;
        parts.push(start+'~'+end+'시');
    }
    return parts.join(', ');
};
export function planGroupedCancellation(events,key,at,settings,adminIds,canManage=()=>true){
    const cfg=normalizeSettings(settings);
    const canceled=new Map();
    for(const e of events){
        if(!canceled.has(e.uid))canceled.set(e.uid,[]);
        canceled.get(e.uid).push(e);
    }
    const schedule=(rows)=>{
        const dates=new Map();
        for(const e of rows){
            const key=JSON.stringify([e.date,e.center||'국제']);
            if(!dates.has(key))dates.set(key,new Map());
            const courts=dates.get(key);
            for(const {court,time} of e.slots){
                if(!courts.has(court))courts.set(court,[]);
                courts.get(court).push(time);
            }
        }
        return [...dates.keys()].sort().map(key=>{
            const [date,center]=JSON.parse(key);
            return venueDetail(center,date,[...dates.get(key)].sort(([a],[b])=>a-b)
                .map(([court,hours])=>court+'코트 '+cancelRange(hours)).join(' / '));
        }).join('\n');
    };
    const entries=new Map();
    const make=(uid,role,rows,lines)=>{
        const size=rows.reduce((a,r)=>a+r.slots.length,0);
        const type=rows.every(e=>e.status==='PENDING')?'가예약 취소':'예약 취소';
        const centers=[...new Set(rows.map(e=>e.center||'국제'))];
        const title=(centers.length===1?venueName(centers[0]):'테니스장')+' '+type+' · '+size+'시간';
        const suffix='\n… 나머지 시간 생략';
        const ownsMemberCopy=role==='admin'&&cfg.member&&cfg.memberSince<=at&&canceled.has(uid);
        entries.set(uid+':'+role,{uid,role,kind:'canceled',centers,id:idHash('batch-canceled:'+key+':'+uid+(ownsMemberCopy?':admin':'')),bookingAt:at,title,bank:'',
            body:lines.length>4000?lines.slice(0,4000-suffix.length)+suffix:lines,
            lockedScreenBody:lines.length>155?lines.slice(0,155).replaceAll('\n',' · ').slice(0,155)+'…':lines.replaceAll('\n',' · ').slice(0,160)});
    };
    if(cfg.admin&&cfg.adminSince<=at){
        for(const uid of new Set(adminIds)){
            // Member copy and administrator's scoped summary are separate.
            const others=[...canceled].filter(([owner])=>owner!==uid).map(([owner,rows])=>[owner,rows.filter(e=>canManage(uid,e.center||'국제'))]).filter(([,rows])=>rows.length);
            if(!others.length)continue;
            make(uid,'admin',others.flatMap(([,rows])=>rows),others.map(([,rows])=>
                ['예약자: '+(safeLine(rows[0].name,40)||'이름 없음'),schedule(rows)].join('\n')).join('\n\n'));
        }
    }
    if(cfg.member&&cfg.memberSince<=at)for(const [uid,rows] of canceled)make(uid,'member',rows,schedule(rows));
    return [...entries.values()];
}
export function approvalTarget(rows, notice, now){
    if(notice.kind!=='received'||notice.role!=='admin'||!bookingIdRe.test(notice.requestId??'')||
       !userIdOK(notice.ownerUid)||!isoDate(notice.date)||!rows.length||rows.length>24)return null;
    const details=[];let first;
    for(const {id,d} of rows){
        if(d?.requestId!==notice.requestId||d.uid!==notice.ownerUid||d.date!==notice.date||d.center!==(notice.center||'국제')||
           d.status!=='PENDING'||d.paymentUid!=='TRANSFER'||d.source!=='WEB_APP_V10'||d.actorRole!=='USER'||
           epoch(d.at)!==notice.bookingAt||!slotOk(d)||id!==[d.center,d.date,d.court,d.time].join('_')||
           Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00')<=now)continue;
        first??=d;
        // Admin SDK floors to milliseconds; the browser approval guard retains fractional milliseconds.
        const clientStamp=Number.isInteger(d.at?.seconds)&&Number.isInteger(d.at?.nanoseconds)
            ? d.at.seconds*1000+d.at.nanoseconds/1000000 : epoch(d.at);
        details.push({id,time:d.time,court:d.court,approvalIdentity:JSON.stringify([d.requestId,d.uid,clientStamp,d.name||'',d.phone||'',d.center,d.date,d.court,d.time])});
    }
    return first?{details,name:safeLine(first.name,40),phone:typeof first.phone==='string'?first.phone:'',date:first.date,center:first.center}:null;
}

const depositIdOk=v=>typeof v==='string'&&/^req_[A-Za-z0-9_-]{5,120}$/.test(v);
const depositStart=d=>Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00');
export function depositReportKey(id,seconds,nanos){
    return depositIdOk(id)&&Number.isSafeInteger(seconds)&&seconds>0&&
        Number.isInteger(nanos)&&nanos>=0&&nanos<1e9?id+':'+seconds+':'+nanos:null;
}
export function depositReportGroup(rows,uid,anchor,key,now){
    if(!userIdOK(uid)||!key||!Array.isArray(rows)||!rows.length||rows.length>24)return null;
    const live=({id,d})=>d?.uid===uid&&d.source==='WEB_APP_V10'&&d.actorRole==='USER'&&d.paymentUid==='TRANSFER'&&
        d.status==='PENDING'&&depositReportKey(d.requestId,d.at?.seconds,d.at?.nanoseconds)===key&&
        cancellationSlot(d,id,now)&&depositStart(d)>now;
    const seed=rows.find(r=>r.id===anchor&&live(r))?.d;
    if(!seed)return null;
    const slots=rows.filter(r=>live(r)&&r.d.date===seed.date&&r.d.center===seed.center).map(({d})=>({court:d.court,time:d.time}));
    return {uid,requestId:seed.requestId,date:seed.date,center:seed.center,name:safeLine(seed.name,40),reservationAt:epoch(seed.at),
        key,slots,until:Math.max(...slots.map(s=>depositStart({...s,date:seed.date})))+3600000};
}
export function planDepositNotices(group,amount,at,adminIds){
    const slots=venueDetail(group.center,group.date,slotLabel(group.slots));
    const body=[group.name?'예약자: '+group.name:'',slots,'회원이 알린 이체 금액: '+amount.toLocaleString('ko-KR')+'원',
        '입금이 확인된 것은 아니에요. 계좌 거래내역을 확인한 뒤 승인해 주세요.'].filter(Boolean).join('\n');
    return [...new Set(adminIds)].filter(uid=>uid!==group.uid).map(uid=>({
        uid,id:idHash('deposit-reported:'+group.uid+':'+group.key+':'+uid),role:'admin',kind:'deposit_reported',
        bookingAt:at,title:venueName(group.center)+' 입금 확인 요청',body,bank:'',
        lockedScreenBody:'회원이 입금 완료를 알렸어요. 예약 앱에서 확인해 주세요.',
        requestId:group.requestId,date:group.date,center:group.center||'국제',ownerUid:group.uid,reservationAt:group.reservationAt,reportKey:group.key,
    }));
}
export function depositReportApproval(rows,item,now){
    if(item?.kind!=='deposit_reported'||item.role!=='admin'||typeof item.reportKey!=='string')return null;
    const exact=rows.filter(({d})=>depositReportKey(d?.requestId,d?.at?.seconds,d?.at?.nanoseconds)===item.reportKey);
    return approvalTarget(exact,{...item,kind:'received',bookingAt:item.reservationAt},now);
}
export function activeDepositReports(doc,now){
    return (Array.isArray(doc?.recent)?doc.recent:[]).filter(r=>typeof r?.key==='string'&&Number.isFinite(r.until)&&r.until>now);
}

// The queue uses the same reservation generation as the durable member receipt.
export function depositReviewCandidates(rows,now){
    const groups=new Map();
    for(const row of rows){
        const {id,d}=row;
        const key=depositReportKey(d?.requestId,d?.at?.seconds,d?.at?.nanoseconds);
        if(!key||d.actorRole!=='USER'||d.source!=='WEB_APP_V10'||d.status!=='PENDING'||
           d.paymentUid!=='TRANSFER'||!cancellationSlot(d,id,now)||depositStart(d)<=now)continue;
        const groupKey=JSON.stringify([d.uid,d.center,d.date,key]);
        let group=groups.get(groupKey);
        if(!group){group=[];groups.set(groupKey,group);}
        group.push(row);
    }
    return [...groups.values()].filter(rows=>rows.length<=24).map(rows=>{
        rows.sort((a,b)=>a.d.court-b.d.court||a.d.time-b.d.time);
        const first=rows[0];
        const d=first.d;
        return {rows,first,key:depositReportKey(d.requestId,d.at.seconds,d.at.nanoseconds)};
    });
}
export function depositReviewDeadline(group,policy){
    const {rows,first:{d}}=group, since=epoch(policy?.activeSince), at=epoch(d.at), minutes=policy?.minutes;
    if(policy?.enabled!==true||policy.mode!=='unapproved'||!since||at<since||
       !Number.isInteger(minutes)||minutes<15||minutes>10080||rows.length!==d.requestSlotCount||
       rows.some(({d:slot})=>slot.requestSlotCount!==rows.length||
           slot.expiryConsentRequestId!==d.requestId||slot.expiryPolicySinceMs!==since||slot.expiryMinutes!==minutes||
           slot.approvedAt||slot.paidAt||slot.paymentConfirmedAt||slot.paymentStatus||slot.expiryHold===true))return null;
    const deadline=at+minutes*60_000;
    return rows.every(({d})=>depositStart(d)>deadline)?deadline:null;
}
export function depositReviewRows(groups,receipts,policy,locked,now){
    const result=[];
    for(const group of groups){
        const {rows,first:{id,d},key}=group;
        const reported=activeDepositReports(receipts.get(d.uid),now).find(r=>r.key===key&&Number.isFinite(r.at));
        if(!reported)continue;
        const deadline=rows.some(row=>locked.has(row.id))?null:depositReviewDeadline(group,typeof policy==='function'?policy(d.center):policy);
        result.push({anchor:id,requestId:d.requestId,seconds:d.at.seconds,nanos:d.at.nanoseconds,
            name:safeLine(d.name,40),date:d.date,center:d.center,slots:rows.map(({d})=>({court:d.court,time:d.time})),
            reportedAt:reported.at,deadline});
    }
    return result.sort((a,b)=>(a.deadline??Infinity)-(b.deadline??Infinity)||a.reportedAt-b.reportedAt||a.anchor.localeCompare(b.anchor));
}
export function depositReviewApproval(rows,anchor,key,receipt,now){
    const group=depositReviewCandidates(rows,now).find(({rows,key:k})=>k===key&&rows.some(r=>r.id===anchor));
    if(!group||!activeDepositReports(receipt,now).some(r=>r.key===key))return null;
    const {d}=group.first;
    return approvalTarget(group.rows,{kind:'received',role:'admin',requestId:d.requestId,ownerUid:d.uid,
        date:d.date,center:d.center,bookingAt:epoch(d.at)},now);
}

export function approvalStamp(d){
    const at=d?.approvedAt;
    if(Number.isInteger(at?.seconds)&&Number.isInteger(at?.nanoseconds))return at.seconds+':'+at.nanoseconds;
    const ms=epoch(at);
    return ms?String(ms):'';
}
export function approvedSlot(before,after,id,now){
    const at=epoch(after?.approvedAt);
    if(before?.status!=='PENDING'||after?.status!=='BOOKED'||!at||!approvalStamp(after)||
       at>now+15000||now-at>1800000||before.uid!==after.uid||before.requestId!==after.requestId||
       epoch(before.at)!==epoch(after.at)||before.center!==after.center||before.date!==after.date||
       before.court!==after.court||before.time!==after.time||
       (before.paymentUid&&before.paymentUid!=='TRANSFER')||
       (after.paymentUid&&after.paymentUid!=='TRANSFER'))return null;
    const slot=cancellationSlot(after,id,at);
    return slot?{...slot,requestId:bookingIdRe.test(after.requestId??'')?after.requestId:null,
        stamp:approvalStamp(after),sourceAt:epoch(before.at),id}:null;
}
export function planApproval(group,key,settings){
    const cfg=normalizeSettings(settings);
    if(!cfg.member||cfg.memberSince>group.at||!group.slots.length)return null;
    const details=venueDetail(group.center,group.date,slotLabel(group.slots));
    const summary='입금 확인이 끝나 예약이 확정되었습니다.';
    return {uid:group.uid,role:'member',kind:'approved',id:idHash('booking-approved:'+key+':'+group.uid),
        bookingAt:group.at,center:group.center||'국제',title:venueName(group.center)+' 예약 확정',bank:'',
        body:[details,summary].join('\n').slice(0,240),lockedScreenBody:[details,summary].join(' · ').slice(0,160)};
}

// Never copy the post's free text into a notification. Only accept exactly the booking
// rows generated in the designated section; format fresh output from parsed fields.
// Refund board routing must never widen private post read permissions.
export const refundPublicVenue=(settings,center)=>knownVenue(center)&&(center==='국제'||
    settings?.centerVisibility?.[center]===true&&settings?.centerPublicationApprovals?.[center]===true);
export const refundBoardVenueAllowed=(settings,profile,center)=>knownVenue(center)&&(profile?.isAdmin===true||refundPublicVenue(settings,center));
export function refundPostVenue(stub,privatePost){
    // Legacy international requests predate venue metadata. Missing confidential
    // records and explicitly malformed venue IDs are not guessed.
    if(stub?.privateRefund===true&&!privatePost)return null;
    const value=stub?.privateRefund===true?privatePost.center:(stub?.center??stub?.cancelCenter);
    return value==null?'국제':knownVenue(value)?value:null;
}
const refundToken=(d)=>JSON.stringify([d?.requestId||'',d?.at?.seconds??null,d?.at?.nanoseconds??0,String(d?.ownerId||d?.uid||''),d?.status||'']);
export function refundSelectedSlot(d,id,uid,owner,center,now){
    if(!d||!knownVenue(center)||!validVenueSlotId(id)||d.center!==center||
       !['PENDING','BOOKED','FIXED'].includes(d.status)||!slotOk(d,center)||
       id!==[center,d.date,d.court,d.time].join('_')||!isoDate(d.date))return null;
    const rowOwner=String(d.ownerId||d.uid||'');
    if(rowOwner!==uid)return null;
    const end=Date.parse(d.date+'T'+String(d.time).padStart(2,'0')+':00:00+09:00')+3600000;
    if(!Number.isFinite(end)||end<=now)return null;
    return {id,center,date:d.date,court:d.court,time:d.time,status:d.status,stamp:refundToken(d)};
}
export function validRefundSelection(selections,docs,slots,uid,owner,center,now){
    if(!Array.isArray(selections)||!selections.length||selections.length>30||
       selections.length!==docs.length||slots.length!==selections.length||
       new Set(selections.map(s=>s?.id)).size!==selections.length)return false;
    const expected=new Set(slots.map(s=>[s.center||'국제',s.date,s.court,s.time].join('_')));
    return selections.every(s=>{
        const d=docs.find(item=>item.id===s?.id);
        const row=d&&refundSelectedSlot(d.data,s.id,uid,owner,center,now);
        return row&&typeof s.stamp==='string'&&s.stamp===row.stamp&&expected.has(row.id);
    });
}
export function refundBookingSlots(content){
    if(typeof content!=='string')return [];
    const lines=content.split(/\r?\n/);
    const headers=lines.map((line,i)=>line.trim()==='[취소 대상]'?i:-1).filter(i=>i>=0);
    if(headers.length!==1)return [];
    const end=lines.findIndex((line,i)=>i>headers[0]&&/^-{5,}$/.test(line.trim()));
    if(end<0)return [];
    const rows=lines.slice(headers[0]+1,end).filter(line=>line.trim());
    if(!rows.length||rows.length>100)return [];
    const slots=new Map();
    for(const line of rows){
        const parts=line.trim().match(/^- (?:(국제|능동|동부|원도심) )?(20\d{2}-\d{2}-\d{2}) ([1-8])코트 (\d{1,2}):00(?: \(환불예정: [0-9,]{1,16}원\))?$/);
        if(!parts)return [];
        const [,center,date,c,h]=parts, time=Number(h),court=Number(c);
        const dt=new Date(date+'T00:00:00Z');
        if(!Number.isFinite(dt.getTime())||dt.toISOString().slice(0,10)!==date||!venueSlotOk(center||'국제',court,time))return [];
        slots.set((center||'국제')+':'+date+':'+court+':'+time,{...(center?{center}:{}),date,court,time});
    }
    return [...slots.values()].sort((a,b)=>a.date.localeCompare(b.date)||a.court-b.court||a.time-b.time);
}

export function refundBookingSummary(slots,maxRows=5){
    const grouped=[];
    for (const {date,court,time,center} of slots){
        const g=grouped.at(-1);
        if(g&&g.date===date&&g.court===court&&g.center===center&&g.end===time)g.end=time+1;
        else grouped.push({date,center,court,start:time,end:time+1});
    }
    const hh=h=>String(h).padStart(2,'0')+':00';
    const rows=grouped.slice(0,maxRows).map(({date,center,court,start,end})=>(center?venueName(center)+' ':'')+date+' '+court+'코트 '+hh(start)+'~'+hh(end));
    if(grouped.length>maxRows)rows.push('외 '+(grouped.length-maxRows)+'개 시간대');
    return rows.join(' · ');
}

function labelledRefundAccount(content){
    if(typeof content!=='string')return '';
    const lines=content.split(/\r?\n/).map(line=>line.match(/^\s*환불\s*계좌(?:\s*정보)?\s*[:：]\s*(.*?)\s*$/)).filter(Boolean);
    return lines.length===1&&lines[0][1].length<=160?lines[0][1]:'';
}
function normalizeRefundAccount(value){
    if(!value||typeof value!=='object'||['bank','number','holder'].some(field=>typeof value[field]!=='string'))return null;
    const clean=v=>v.trim().replace(/ +/g,' ');
    const bank=clean(value.bank), number=value.number.trim().replace(/[ -]/g,''), holder=clean(value.holder);
    const label=/^[\p{L}\p{M}][\p{L}\p{M} .()·&-]*$/u;
    if(bank.length>50||holder.length>60||!label.test(bank)||!label.test(holder)||!/^\d{6,24}$/.test(number))return null;
    return {bank,number,holder};
}

export function verifiedRefundAccount(content,value){
    const account=normalizeRefundAccount(value);
    const label=labelledRefundAccount(content).replace(/ +/g,' ');
    if(!label||!account)return null;
    return label===[account.bank,account.number,account.holder].join(' ')?account:null;
}

export function readPriorRefundAccount(content,structured){
    const verified=verifiedRefundAccount(content,structured);
    if(verified)return verified;
    const line=labelledRefundAccount(content);
    if(!line)return null;
    const slash=line.split('/').map(p=>p.trim());
    if(slash.length===3&&/^[0-9 -]+$/.test(slash[1]))
        return normalizeRefundAccount({bank:slash[0],number:slash[1],holder:slash[2]});
    const parts=line.match(/^([^0-9]+?) +([0-9]+(?:-[0-9]+)*) +([^0-9]+)$/u);
    return parts?normalizeRefundAccount({bank:parts[1],number:parts[2],holder:parts[3]}):null;
}
