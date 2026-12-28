/* 국제 테니스장 예약 앱 · 관리자 회원 정보 및 시민인증 관리 */
// Shared member directory access is separate from common operational controls.
function canManageMemberDirectory(profile = typeof currentUser !== 'undefined' ? currentUser : null,
    global = typeof isDeveloperAccount === 'function' && isDeveloperAccount()) {
    return (typeof canManageSharedMembers==='function' && canManageSharedMembers(profile,global)) ||
        (profile?.isAdmin===true && Array.isArray(profile.managedCenters) &&
         profile.managedCenters.length===4 &&
         ['국제','능동','동부','원도심'].every(id=>profile.managedCenters.includes(id)));
}
(function(){
  'use strict';
  let memberRows = [], selectedMemberId = '', ownerUid = '', generation = 0, loadSequence = 0;
  let busy = false, loadingList = false, proofReview = null, manualReviewOpen = false, unsubscribe = null;
  const $=id=>document.getElementById(id);
  const modal=()=>$('modalMemberManager');
  const emailOk=value=>/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
  const statusOf=x=>x?.isCitizen===true?'APPROVED':String(x?.verifStatus||'NONE').toUpperCase();
  const canManuallyVerify=x=>['NONE','REJECTED'].includes(statusOf(x));
  const statusLabel=x=>({APPROVED:'인증 완료',PENDING:'승인 대기',REJECTED:'반려',NONE:'미인증'}[statusOf(x)]||'미인증');
  const selected=()=>memberRows.find(r=>r.id===selectedMemberId);
  const status=(msg)=>{$('memberActionStatus').textContent=msg;};
  const directoryAllowed=(profile)=>typeof canManageMemberDirectory==='function'&&canManageMemberDirectory(profile);
  const targetAllowed=member=>member?.isAdmin!==true || (typeof canManageSharedMembers==='function'&&canManageSharedMembers());
  const active=ctx=>Boolean(ctx?.uid&&isAdmin===true&&directoryAllowed()&&auth.currentUser?.uid===ctx.uid&&ownerUid===ctx.uid&&
    generation===ctx.generation&&selectedMemberId===ctx.id&&modal()?.style.display==='flex');
  const context=()=>({uid:ownerUid,generation,id:selectedMemberId});
  async function checkAdmin(uid){
    if(!uid||auth.currentUser?.uid!==uid||isAdmin!==true)return false;
    const doc=await db.collection('users').doc(uid).get({source:'server'});
    return auth.currentUser?.uid===uid&&isAdmin===true&&doc.data()?.isAdmin===true&&directoryAllowed(doc.data());
  }
  const summary=(id,data)=>({id,...Object.fromEntries(['name','phone','email','isCitizen','verifStatus','isAdmin','managedCenters'].filter(key=>Object.prototype.hasOwnProperty.call(data||{},key)).map(key=>[key,data[key]]))});
  function clearProof(){
    if (proofReview?.blobUrl) URL.revokeObjectURL(proofReview.blobUrl);
    proofReview=null;
    const img=$('memberCitizenImage');
    if(img){img.onload=null;img.onerror=null;img.removeAttribute('src');img.hidden=true;}
    if($('memberCitizenReview'))$('memberCitizenReview').hidden=true;
    if($('memberCitizenAddress'))$('memberCitizenAddress').textContent='';
    if($('memberCitizenReviewed'))$('memberCitizenReviewed').checked=false;
    manualReviewOpen=false;
    if($('memberCitizenManualReview'))$('memberCitizenManualReview').hidden=true;
    if($('memberCitizenManualAttested'))$('memberCitizenManualAttested').checked=false;
  }
  function ensureModal(){
    if(modal())return;
    const el=document.createElement('div');
    el.id='modalMemberManager';el.className='modal-mask';
    el.innerHTML=`<div class="modal-win" style="max-width:720px;max-height:88vh;overflow:auto;">
      <button type="button" class="modal-close" aria-label="회원 정보 관리 닫기" onclick="closeMemberManager()" style="background:none;border:0;">×</button>
      <div class="modal-head">👤 회원 정보 관리</div>
      <p style="margin:0 0 12px;color:#475569;font-size:.84rem;line-height:1.5;">연락처와 로그인 계정 정보는 별개입니다. 로그인 이메일 변경은 회원 본인이 앱 설정에서 본인 확인 후 완료합니다.</p>
      <div style="display:flex;gap:7px;margin-bottom:10px;">
        <input id="memberManagerSearch" type="search" aria-label="회원 검색" placeholder="이름 · 전화번호 · 이메일 검색" style="flex:1;min-width:0;padding:11px;border:1px solid #cbd5e1;border-radius:8px;" oninput="filterMemberManager()">
        <button type="button" class="btn-sm bg-blue" onclick="loadMemberManager()">새로고침</button>
      </div>
      <div id="memberManagerCount" style="font-size:.75rem;color:#64748b;margin-bottom:7px;"></div>
      <div id="memberManagerList" style="border:1px solid #e2e8f0;border-radius:10px;max-height:240px;overflow:auto;margin-bottom:14px;"></div>
      <div id="memberManagerEditor" style="display:none;border:1px solid #cbd5e1;border-radius:12px;padding:14px;">
        <h3 id="memberEditHeading">선택 회원 수정</h3>
        <div class="inp-row"><label for="memberEditName">이름</label><input id="memberEditName" type="text" maxlength="40"></div>
        <div class="inp-row"><label for="memberEditPhone">전화번호</label><input id="memberEditPhone" type="tel" maxlength="30"></div>
        <div class="inp-row"><label for="memberEditEmail">연락용 이메일</label><input id="memberEditEmail" type="email" maxlength="120"></div>
        <button id="memberEditSaveBtn" type="button" class="btn-full bg-blue" onclick="saveMemberManagerEdit()" style="margin-top:0;">회원 정보 저장</button>
        <section id="memberVenueAssignment" hidden style="margin-top:16px;border-top:1px solid #cbd5e1;padding-top:10px;">
          <strong>관리 구장 지정 (개발자 전용)</strong>
          <p>복수 선택 가능 · 선택한 구장만 관리 · 모두 해제하면 관리자 권한 해제</p>
          <div id="memberVenueChecks" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:10px;"></div>
          <button id="memberVenueSave" type="button" class="btn-full bg-blue" onclick="saveMemberVenueAssignment()">관리 구장 저장</button>
        </section>
        <section style="margin-top:16px;border-top:1px solid #cbd5e1;padding-top:10px;">
          <strong>로그인 계정</strong>
          <p style="font-size:.8rem;margin:7px 0;">이메일·비밀번호로 가입한 회원에게만 재설정 메일을 보낼 수 있습니다. 소셜 로그인 비밀번호는 해당 서비스에서 변경해야 합니다.</p>
          <button id="memberPasswordResetBtn" type="button" class="btn-sm bg-gray" onclick="resetMemberManagerPassword()">비밀번호 재설정 메일 보내기</button>
        </section>
        <section style="margin-top:16px;border-top:1px solid #cbd5e1;padding-top:10px;">
          <strong>김해시민 인증</strong>
          <p id="memberCitizenStatus" style="font-size:.84rem;margin:7px 0;"></p>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button id="memberCitizenProofBtn" type="button" class="btn-sm bg-gray" onclick="reviewMemberCitizenProof()" hidden>증빙 사진 확인</button>
            <button id="memberCitizenApproveBtn" type="button" class="btn-sm bg-blue" onclick="changeMemberCitizenStatus('APPROVED')" hidden disabled>승인</button>
            <button id="memberCitizenRejectBtn" type="button" class="btn-sm bg-gray" onclick="changeMemberCitizenStatus('REJECTED')" hidden>반려</button>
            <button id="memberCitizenManualBtn" type="button" class="btn-sm bg-blue" aria-controls="memberCitizenManualReview" aria-expanded="false" onclick="openMemberCitizenManualReview()" hidden>인증하기</button>
            <button id="memberCitizenRevokeBtn" type="button" class="btn-sm bg-red" onclick="changeMemberCitizenStatus('REVOKED')" hidden>인증 취소</button>
          </div>
          <div id="memberCitizenManualReview" hidden style="margin-top:10px;padding:10px;border:1px solid #cbd5e1;border-radius:8px;">
            <p style="margin:0 0 8px;font-size:.84rem;">앱 밖에서 증빙을 확인한 경우에만 사용하세요. 증빙을 확인할 수 없다면 회원에게 앱에서 인증을 신청해 달라고 해 주세요. 여기에는 증빙 사진이나 번호를 입력하지 않습니다.</p>
            <label style="display:flex;gap:7px;align-items:start;"><input type="checkbox" id="memberCitizenManualAttested" onchange="syncMemberCitizenButtons()"> 회원 본인과 일치하는 김해시 거주 증빙을 직접 확인했습니다.</label>
            <button id="memberCitizenManualSubmit" type="button" class="btn-sm bg-blue" style="margin:8px 0 0;" onclick="manuallyVerifyMemberCitizen()" disabled>확인하고 인증하기</button>
          </div>
          <div id="memberCitizenReview" hidden style="margin-top:8px;">
            <p id="memberCitizenAddress" style="font-size:.8rem;overflow-wrap:anywhere;"></p>
            <img id="memberCitizenImage" alt="선택 회원의 시민인증 증빙" referrerpolicy="no-referrer" style="max-width:100%;max-height:360px;object-fit:contain;" hidden>
            <label><input type="checkbox" id="memberCitizenReviewed" onchange="syncMemberCitizenButtons()"> 증빙을 확인했습니다</label>
          </div>
        </section>
        <p id="memberActionStatus" role="status" aria-live="polite" style="font-size:.86rem;min-height:1.2em;line-height:1.5;"></p>
      </div>
    </div>`;
    document.body.appendChild(el);
  }

  window.syncMemberCitizenButtons=function(){
    const member=selected();
    if(!member)return;
    const current=statusOf(member),lockedTarget=!targetAllowed(member);
    $('memberCitizenStatus').textContent=statusLabel(member);
    $('memberCitizenProofBtn').hidden=current!=='PENDING';
    $('memberCitizenRejectBtn').hidden=current!=='PENDING';
    $('memberCitizenApproveBtn').hidden=current!=='PENDING';
    $('memberCitizenRevokeBtn').hidden=current!=='APPROVED';
    const manual=canManuallyVerify(member);
    $('memberCitizenManualBtn').hidden=!manual;
    $('memberCitizenManualBtn').setAttribute('aria-expanded',String(manual&&manualReviewOpen));
    $('memberCitizenManualReview').hidden=!manual||!manualReviewOpen;
    $('memberCitizenManualAttested').disabled=busy||loadingList||lockedTarget;
    $('memberCitizenManualSubmit').disabled=busy||loadingList||lockedTarget||!manual||!manualReviewOpen||!$('memberCitizenManualAttested').checked;
    for(const id of ['memberEditSaveBtn','memberPasswordResetBtn','memberCitizenProofBtn','memberCitizenRejectBtn','memberCitizenRevokeBtn','memberCitizenManualBtn'])
      $(id).disabled=busy||loadingList||lockedTarget;
    $('memberCitizenApproveBtn').disabled=busy||loadingList||lockedTarget||!proofReview?.loaded||!$('memberCitizenReviewed').checked;
  };

  window.openMemberManager=async function(){
    if(isAdmin!==true||!auth.currentUser?.uid||!directoryAllowed())return alert('공통 회원 관리 권한이 필요합니다.');
    ensureModal();
    window.closeMemberManager();
    ownerUid=auth.currentUser.uid;
    const openedUid=ownerUid;
    modal().style.display='flex';
    unsubscribe=auth.onAuthStateChanged(user=>{
      if(ownerUid===openedUid&&user?.uid!==openedUid)window.closeMemberManager();
    });
    await window.loadMemberManager();
  };
  window.closeMemberManager=function(){
    unsubscribe?.();unsubscribe=null;
    ownerUid='';selectedMemberId='';memberRows=[];busy=false;loadingList=false;generation++;loadSequence++;
    const el=modal();if(!el)return;
    el.style.display='none';
    $('memberManagerEditor').style.display='none';
    $('memberManagerSearch').value='';
    $('memberManagerList').replaceChildren();
    $('memberManagerCount').textContent='';
    $('memberEditHeading').textContent='선택 회원 수정';
    $('memberCitizenStatus').textContent='';
    status('');
    for(const id of ['memberEditName','memberEditPhone','memberEditEmail'])$(id).value='';
    clearProof();
  };

  window.loadMemberManager=async function(){
    if(!ownerUid||busy)return;
    const ctx=context(),seq=++loadSequence;
    loadingList=true;
    window.syncMemberCitizenButtons();
    const list=$('memberManagerList');
    list.textContent='회원 정보를 불러오는 중…';
    try{
      if(!await checkAdmin(ctx.uid))throw Error('서버에서 관리자 권한을 확인할 수 없습니다.');
      if(!active(ctx)||seq!==loadSequence)return;
      const snap=await db.collection('users').get({source:'server'});
      if(!active(ctx)||seq!==loadSequence)return;
      memberRows=snap.docs.map(d=>summary(d.id,d.data()));
      memberRows.sort((a,b)=>String(a.name||'').localeCompare(String(b.name||''),'ko'));
      const member=selected();
      if(member)renderSelected(member,false);
      else{
        selectedMemberId='';
        $('memberManagerEditor').style.display='none';
        clearProof();
      }
      window.filterMemberManager();
    }catch(err){if(active(ctx)&&seq===loadSequence)list.textContent='불러오기 실패: '+(err.message||err);}
    finally{if(active(ctx)&&seq===loadSequence){loadingList=false;window.syncMemberCitizenButtons();}}
  };

  window.filterMemberManager=function(){
    if(!ownerUid||auth.currentUser?.uid!==ownerUid||isAdmin!==true)return;
    const q=String($('memberManagerSearch').value||'').trim().toLowerCase().replace(/\s+/g,'');
    const rows=!q?memberRows:memberRows.filter(x=>[x.name,x.phone,x.email].some(v=>String(v||'').toLowerCase().replace(/\s+/g,'').includes(q)));
    $('memberManagerCount').textContent=`전체 ${memberRows.length}명 · 검색결과 ${rows.length}명`;
    const list=$('memberManagerList');
    list.replaceChildren();
    if(!rows.length){ list.textContent='검색 결과가 없습니다.'; return; }
    const children=rows.slice(0,300).map(x=>{
      const button=document.createElement('button');
      button.type='button';
      button.style.cssText='width:100%;text-align:left;border:0;border-bottom:1px solid #e2e8f0;background:white;color:#0f172a;padding:10px 12px;cursor:pointer;overflow-wrap:anywhere;';
      button.setAttribute('aria-pressed',String(x.id===selectedMemberId));
      const title=document.createElement('strong');title.textContent=x.name||'(이름 없음)';
      const detail=document.createElement('div');detail.textContent=`${x.phone||'-'} · ${x.email||'-'} · ${statusLabel(x)}`;
      detail.style.cssText='font-size:.75rem;color:#475569;margin-top:3px;';
      button.append(title,detail);
      button.onclick=()=>window.selectMemberManager(x.id);
      return button;
    });
    list.append(...children);
    if(rows.length>300)list.append('검색 결과가 많아 300명까지만 표시합니다. 검색어를 입력하세요.');
  };
  function renderSelected(x,scroll){
    clearProof();
    $('memberEditName').value=x.name||'';
    $('memberEditPhone').value=x.phone||'';
    $('memberEditEmail').value=x.email||'';
    $('memberEditHeading').textContent=(x.name||'선택 회원')+' · 회원 정보';
    $('memberManagerEditor').style.display='block';
    const panel=$('memberVenueAssignment'), checks=$('memberVenueChecks');
    panel.hidden=!(typeof hasDeveloperAccess==='function' && hasDeveloperAccess() && typeof currentUser!=='undefined' && currentUser?.isAdmin===true) || x.id===auth.currentUser?.uid;
    if(!panel.hidden)checks.replaceChildren(...Object.keys(CENTERS).map(id=>{
      const label=document.createElement('label'), input=document.createElement('input');
      input.type='checkbox';input.value=id;input.checked=getManagedVenueIds(x,false).includes(id);
      label.append(input,document.createTextNode(' '+CENTERS[id].name));
      return label;
    }));
    status(targetAllowed(x)?'':'관리자 계정 정보 변경은 개발자에게 요청해 주세요.');
    window.syncMemberCitizenButtons();
    if(scroll)$('memberManagerEditor').scrollIntoView({behavior:'smooth',block:'nearest'});
  }
  window.selectMemberManager=function(id){
    const x=memberRows.find(r=>r.id===id);
    if(!x||busy||loadingList||!active(context()))return;
    generation++;
    selectedMemberId=id;
    renderSelected(x,true);
    window.filterMemberManager();
  };

  async function run(fn){
    const ctx=context(),member=selected();
    if(busy||loadingList||!member||!active(ctx))return;
    if(!targetAllowed(member)){status('관리자 계정 정보 변경은 개발자에게 요청해 주세요.');return;}
    busy=true;window.syncMemberCitizenButtons();
    try{await fn(ctx,member);}
    catch(err){if(active(ctx))status(err?.message||'처리하지 못했습니다. 다시 시도해 주세요.');}
    finally{if(active(ctx)){busy=false;window.syncMemberCitizenButtons();}}
  }
  window.saveMemberVenueAssignment=()=>run(async(ctx,old)=>{
    if(!hasDeveloperAccess() || !isDeveloperAccount() || old.id===ctx.uid)throw Error('개발자 본인 확인이 필요합니다.');
    const ids=Array.from($('memberVenueChecks').querySelectorAll('input:checked')).map(input=>input.value);
    if(!confirm((old.name||'회원')+' 관리 구장: '+(ids.join(', ')||'권한 해제')+' · 저장할까요?'))return;
    const ref=db.collection('users').doc(old.id);
    await db.runTransaction(async tx=>{
      const actor=await tx.get(db.collection('users').doc(ctx.uid)),target=await tx.get(ref);
      if(!active(ctx)||!hasDeveloperAccess()||actor.data()?.isAdmin!==true||!target.exists)throw Error('관리 권한을 확인할 수 없습니다.');
      tx.update(ref,{isAdmin:ids.length>0,managedCenters:ids});
    });
    if(active(ctx)){old.isAdmin=ids.length>0;old.managedCenters=ids;status('관리 구장 저장 완료');}
  });
  window.saveMemberManagerEdit=()=>run(async(ctx,old)=>{
    const next={name:$('memberEditName').value.trim(),phone:$('memberEditPhone').value.trim(),email:$('memberEditEmail').value.trim()};
    if(!next.name)throw Error('이름을 입력해 주세요.');
    if(next.email&&!emailOk(next.email))throw Error('연락용 이메일 형식을 확인해 주세요.');
    const changes=['name','phone','email'].filter(k=>String(old[k]||'')!==next[k]);
    if(!changes.length)throw Error('변경된 내용이 없습니다.');
    const label={name:'이름',phone:'전화번호',email:'연락용 이메일'};
    if(!confirm(`${old.name||'선택 회원'} 회원의 정보를 수정할까요?\n\n${changes.map(k=>`${label[k]}: ${old[k]||'(없음)'} → ${next[k]||'(없음)'}`).join('\n')}\n\n로그인 이메일은 바뀌지 않습니다.`))return;
    const changesOnly=Object.fromEntries(changes.map(k=>[k,next[k]]));
    await db.runTransaction(async tx=>{
      if(!active(ctx))throw Error('선택한 회원 또는 로그인 계정이 바뀌었습니다.');
      const users=db.collection('users'),actorRef=users.doc(ctx.uid),targetRef=users.doc(ctx.id);
      const actor=await tx.get(actorRef),target=ctx.uid===ctx.id?actor:await tx.get(targetRef);
      if(!active(ctx)||actor.data()?.isAdmin!==true||!directoryAllowed(actor.data())||!target.exists)throw Error('관리자 권한 또는 회원 정보를 확인할 수 없습니다.');
      if(changes.some(key=>String(target.data()?.[key]||'')!==String(old[key]||'')))throw Error('회원 정보가 바뀌었습니다. 새로고침 후 다시 시도해 주세요.');
      tx.update(targetRef,{...changesOnly,profileUpdatedAt:firebase.firestore.FieldValue.serverTimestamp(),profileUpdatedBy:'admin'});
    });
    if(!active(ctx))return;
    Object.assign(old,changesOnly);
    $('memberEditHeading').textContent=(old.name||'선택 회원')+' · 회원 정보';
    window.filterMemberManager();
    status('회원 정보를 저장했어요.');
  });

  window.resetMemberManagerPassword=()=>run(async(ctx,member)=>{
    status('로그인 계정을 확인하는 중…');
    const request=()=>bookingRefundPost('memberPasswordResetTarget',{targetUid:ctx.id});
    const result=await request();
    if(!active(ctx))return;
    if(!result?.email||!emailOk(result.email)||!result.maskedEmail)
      throw Error('이메일·비밀번호 로그인 계정이 아니거나 로그인 이메일을 확인할 수 없습니다.');
    if(!confirm(`${member.name||'선택 회원'} 회원에게 비밀번호 재설정 메일을 보낼까요?\n\n로그인 이메일: ${result.maskedEmail}\n\n회원이 메일의 링크를 눌러 직접 새 비밀번호를 정합니다.`)){
      status('재설정 메일을 보내지 않았어요.');return;
    }
    const confirmed=await request();
    if(!active(ctx))return;
    if(confirmed?.email!==result.email)throw Error('로그인 이메일이 바뀌었습니다. 다시 확인해 주세요.');
    try{await auth.sendPasswordResetEmail(confirmed.email);}
    catch(e){throw Error(e?.code==='auth/too-many-requests'?'재설정 요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.':'재설정 메일을 보내지 못했어요. 로그인 계정을 다시 확인해 주세요.');}
    if(active(ctx))status('재설정 메일 발송을 요청했어요. 회원이 받은편지함이나 스팸함에서 확인할 수 있어요.');
  });

  window.reviewMemberCitizenProof=()=>run(async(ctx,member)=>{
    if(statusOf(member)!=='PENDING')return;
    clearProof();
    status('선택한 회원의 증빙을 불러오는 중…');
    if(!await checkAdmin(ctx.uid))throw Error('서버에서 관리자 권한을 확인할 수 없습니다.');
    if(!active(ctx))return;
    const doc=await db.collection('users').doc(ctx.id).get({source:'server'});
    if(!active(ctx))return;
    const data=doc.data();
    if(!data||statusOf(data)!=='PENDING')throw Error('인증 상태가 바뀌었습니다. 새로고침해 주세요.');
    const url=trustedMemberProofUrl(ctx.id,data.proofUrl);
    if(!url)throw Error('확인할 수 있는 증빙 사진이 없습니다. 승인하려면 회원의 재신청이 필요합니다.');
    const image=$('memberCitizenImage'),review={url,raw:data.proofUrl,loaded:false,blobUrl:null};
    proofReview=review;
    $('memberCitizenAddress').textContent=data.address?'신청 주소: '+data.address:'신청 주소 없음';
    $('memberCitizenReview').hidden=false;
    image.onload=()=>{
      if(!active(ctx)||proofReview!==review)return;
      review.loaded=true;
      image.hidden=false;
      status('증빙을 확인한 뒤 확인란을 체크해 주세요.');
      window.syncMemberCitizenButtons();
    };
    image.onerror=()=>{
      if(!active(ctx)||proofReview!==review)return;
      clearProof();
      status('증빙 사진을 열지 못했어요. 다시 확인해 주세요.');
      window.syncMemberCitizenButtons();
    };
    const blobUrl = await loadCitizenProofBlob(ctx.id, data.proofUrl);
    if (!active(ctx) || proofReview !== review) { URL.revokeObjectURL(blobUrl); return; }
    review.blobUrl = blobUrl;
    image.src=blobUrl;
  });

  window.openMemberCitizenManualReview=function(){
    if(busy||loadingList||!active(context())||!canManuallyVerify(selected()))return;
    clearProof();
    manualReviewOpen=true;
    window.syncMemberCitizenButtons();
    $('memberCitizenManualAttested').focus?.();
  };

  window.manuallyVerifyMemberCitizen=()=>run(async(ctx,member)=>{
    if(!canManuallyVerify(member)||!manualReviewOpen||!$('memberCitizenManualAttested').checked)
      throw Error('김해시 거주 증빙을 직접 확인한 뒤 확인란을 체크해 주세요.');
    // Capture the current server state, not the editable member profile form.
    const fresh=await db.collection('users').doc(ctx.id).get({source:'server'});
    if(!active(ctx))return;
    const profile=fresh.data();
    if(!profile||statusOf(profile)!==statusOf(member)||profile.proofUrl)
      throw Error('인증 신청이 바뀌었거나 등록된 증빙이 있어요. 새로고침 후 기존 신청을 확인해 주세요.');
    const name=String(profile.name||'').trim();
    if(!name)throw Error('회원 이름을 먼저 확인하고 저장해 주세요.');
    if(!confirm(`${name} 회원을 김해시민으로 인증할까요?\n\n거주 증빙을 직접 확인했다는 기록이 남고, 인증 후 김해시민 요금이 적용됩니다.`))return;
    if(!active(ctx)||!manualReviewOpen||!$('memberCitizenManualAttested').checked)return;
    await updateCitizenFromMemberManager(ctx.id,'MANUAL_APPROVED',{
      actorUid:ctx.uid,isCurrent:()=>active(ctx),expectedProof:'',expectedStatus:profile.verifStatus||'NONE',
      expectedCitizen:profile.isCitizen===true,expectedName:profile.name,offlineProofReviewed:true
    });
    if(!active(ctx))return;
    Object.assign(member,{isCitizen:true,verifStatus:'APPROVED'});
    clearProof();
    window.syncMemberCitizenButtons();
    window.filterMemberManager();
    status('김해시민 인증을 완료했어요.');
  });

  window.changeMemberCitizenStatus=decision=>run(async(ctx,member)=>{
    const prior=statusOf(member);
    const approve=decision==='APPROVED',revoke=decision==='REVOKED';
    if(revoke?prior!=='APPROVED':prior!=='PENDING'||(!approve&&decision!=='REJECTED'))return;
    const reviewed=approve&&proofReview?.loaded&&$('memberCitizenReviewed').checked;
    if(approve&&!reviewed)throw Error('증빙 사진을 확인하고 확인란을 체크해 주세요.');
    const fresh=await db.collection('users').doc(ctx.id).get({source:'server'});
    if(!active(ctx))return;
    const profile=fresh.data(),expectedProof=profile?.proofUrl||'';
    if(!profile||statusOf(profile)!==prior||(approve&&proofReview.raw!==expectedProof)){
      clearProof();
      throw Error('인증 신청이 바뀌었습니다. 새로고침 후 증빙을 다시 확인해 주세요.');
    }
    const actionName={APPROVED:'승인',REJECTED:'반려',REVOKED:'취소'}[decision];
    const proofWarning=expectedProof?'\n연결된 증빙 사진은 삭제하고 텍스트 이력만 남깁니다.':'';
    const effect=revoke?'\n회원은 김해시민 할인 대상에서 제외되며, 다시 인증을 신청할 수 있어요.':'';
    if(!confirm(`${member.name||'선택 회원'} 회원의 김해시민 인증을 ${actionName}할까요?${proofWarning}${effect}`))return;
    if(!active(ctx))return;
    const options={actorUid:ctx.uid,isCurrent:()=>active(ctx),expectedProof,expectedStatus:profile.verifStatus||'NONE',
      expectedCitizen:profile.isCitizen===true,reviewedProof:approve?proofReview.url:null};
    const result=revoke?await revokeCitizen(ctx.id,member.name,options):await approveMember(ctx.id,approve,options);
    if(!active(ctx))return;
    Object.assign(member,{isCitizen:approve,verifStatus:revoke?'NONE':decision});
    clearProof();
    window.filterMemberManager();
    status('김해시민 인증을 '+actionName+'했어요.'+(result?.proofCleanupFailed?' 사진 삭제는 실패했습니다. 별도로 점검해 주세요.':''));
  });
})();
