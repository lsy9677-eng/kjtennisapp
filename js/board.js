/*
 * Step 8 - Board module extraction
 * Scope: 게시판/댓글/비밀글/취소요청 게시글 작성 기능만 분리.
 * Reservation save/payment/admin booking core remains in index.dev.html.
 */


let privateRefundDraftId=null;
let privateRefundSmsDraft=null;
let refundFormSequence=0;
let refundSessionUid=null;
let refundAuthObserved=false;

function clearSecureRefundWrite() {
    if(!privateRefundSmsDraft&&document.getElementById('pstCat')?.value!=='취소/환불')return;
    const body=document.getElementById('pstContent');
    if(body)body.value='';
    privateRefundSmsDraft=null;
    privateRefundDraftId=null;
}

function watchRefundAccountSession(uid) {
    refundSessionUid=uid;
    if(refundAuthObserved||typeof auth.onAuthStateChanged!=='function')return;
    refundAuthObserved=true;
    auth.onAuthStateChanged(user=>{
        const next=user?.uid||null;
        if(next===refundSessionUid)return;
        refundSessionUid=next;
        refundFormSequence++;
        document.getElementById('refundAccountForm')?.reset();
        if(document.getElementById('modalRefund')?.style.display==='flex')closeModal('modalRefund');
        if(privateRefundSmsDraft||document.getElementById('pstCat')?.value==='취소/환불'){
            clearSecureRefundWrite();
            if(document.getElementById('modalWrite')?.style.display==='flex')closeModal('modalWrite');
        }
        const dialog=document.getElementById('refundSmsPreview');
        if(dialog?.open)dialog.close();
    });
}

function parseRefundBookingSlots(content) {
    if(typeof content!=='string')return [];
    const lines=content.split(/\r?\n/);
    const headings=lines.map((l,i)=>l.trim()==='[취소 대상]'?i:-1).filter(i=>i>=0);
    if(headings.length!==1)return [];
    const start=headings[0]+1;
    const end=lines.findIndex((l,i)=>i>=start&&/^\s*-{5,}\s*$/.test(l));
    if(end<start)return [];
    const result=[];
    for(const line of lines.slice(start,end)){
        if(!line.trim())continue;
        const m=line.match(/^\s*-\s+(?:(국제|능동|동부|원도심)\s+)?(\d{4}-\d{2}-\d{2})\s+([1-8])코트\s+([01]?\d|2[0-3]):00(?:\s+\(환불예정:\s*[0-9,]+원\))?\s*$/);
        if(m) result.push({...(m[1]?{center:m[1]}:{}),date:m[2],court:Number(m[3]),time:Number(m[4])});
    }
    return result.slice(0,100);
}

function openRefundRequestSmsPreview(message, adminPhone, uid) {
    if(auth.currentUser?.uid!==uid)return;
    const launch=()=>{
        if(auth.currentUser?.uid!==uid)return;
        const isIOS=/iphone|ipad|ipod/i.test(navigator.userAgent);
        const uri='sms:'+adminPhone+(isIOS?'&':'?')+'body='+encodeURIComponent(message);
        if(APP_ENV.isDevelopment)devEffect('sms-mock',uri);
        else location.href=uri;
    };
    const dialog=document.createElement?.('dialog');
    if(!dialog?.showModal){
        if(confirm('관리자에게 보낼 문자 미리보기\n\n'+message+'\n\n문자 앱을 열까요?'))launch();
        return;
    }
    const previous=document.getElementById('refundSmsPreview');
    if(previous?.open)previous.close();
    dialog.id='refundSmsPreview';
    dialog.setAttribute('aria-labelledby','refundSmsPreviewTitle');
    dialog.style.cssText='width:min(430px,90vw);max-height:84dvh;box-sizing:border-box;padding:18px;border:1px solid #cbd5e1;border-radius:14px;background:var(--court-panel,#fff);color:var(--court-ink,#172238);';
    const title=document.createElement('h2');
    title.id='refundSmsPreviewTitle';
    title.style.cssText='font-size:1rem;margin:0 0 8px';
    title.textContent='관리자에게 보낼 문자';
    const blurb=document.createElement('p');
    blurb.style.cssText='font-size:.85rem;margin:0 0 8px;line-height:1.45';
    blurb.textContent='취소 요청은 등록됐어요. 문자 앱에서 보내기를 눌러야 전송돼요. 계좌번호는 문자에 넣지 않았어요.';
    const preview=document.createElement('pre');
    preview.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere;padding:10px;border:1px solid #cbd5e1;border-radius:8px;font:inherit;font-size:.85rem;margin:0 0 12px';
    preview.textContent=message;
    const actions=document.createElement('div');
    actions.style.cssText='display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end';
    const btn=(label,primary,click)=>{
        const el=document.createElement('button');
        el.type='button';
        el.className='btn-sm '+(primary?'bg-blue':'bg-gray');
        el.style.minHeight='38px';
        el.textContent=label;
        el.onclick=click;
        return el;
    };
    actions.append(btn('닫기',false,()=>dialog.close()));
    if(navigator.clipboard?.writeText)actions.append(btn('본문 복사',false,async()=>{
        if(auth.currentUser?.uid!==uid)return;
        try{await navigator.clipboard.writeText(message);blurb.textContent='문자 본문을 복사했어요. 문자 앱에 이전 초안이 보이면 붙여넣어 주세요.';}
        catch(_){blurb.textContent='복사하지 못했어요. 아래 본문을 길게 눌러 복사해 주세요.';}
    }));
    actions.append(btn('문자 앱 열기',true,()=>{try{launch();dialog.close();}catch(_){blurb.textContent='문자 앱을 열지 못했어요. 아래 본문을 복사해 보내 주세요.';}}));
    dialog.append(title,blurb,preview,actions);
    dialog.addEventListener('close',()=>dialog.remove(),{once:true});
    document.body.append(dialog);
    dialog.showModal();
}


function refundRequestSms(postId, name, slots=[],center='국제') {
    if(!/^[A-Za-z0-9]{20}$/.test(postId||''))throw Error('비공개 요청글 주소를 만들지 못했어요.');
    const link='https://tenniskj-app.pages.dev/#refund-post='+postId;
    const booker=String(name||'').replace(/[\s\u0000-\u001f\u007f]+/g,' ').trim().slice(0,40)||'회원';
    const rows=[];
    for(const slot of Array.isArray(slots)?slots:[]){
        const {date,court,time}=slot||{};
        if(!/^\d{4}-\d{2}-\d{2}$/.test(date)||!Number.isInteger(court)||court<1||court>8||
            !Number.isInteger(time)||time<0||time>23)continue;
        rows.push({date,court,time});
    }
    rows.sort((a,b)=>a.date.localeCompare(b.date)||a.court-b.court||a.time-b.time);
    const ranges=[];
    for(const row of rows){
        const prev=ranges.at(-1);
        if(prev&&prev.date===row.date&&prev.court===row.court&&row.time<=prev.end)prev.end=Math.max(prev.end,row.time+1);
        else ranges.push({...row,end:row.time+1});
    }
    const hm=h=>String(h).padStart(2,'0')+':00';
    const maxLines=10;
    return ['['+(center==='국제'?'장유국제테니스장':center+'테니스장')+' 예약 취소 요청]','예약자: '+booker,
        ...(ranges.length?ranges.slice(0,maxLines).map(r=>r.date+' '+r.court+'코트 '+hm(r.time)+'~'+hm(r.end)):
            ['취소 요청이 등록됐어요. 자세한 내용은 아래 글에서 확인해 주세요.']),
        ...(ranges.length>maxLines?['외 '+(ranges.length-maxLines)+'개 시간대 (전체 내역은 아래 글)']:[]),
        '', '비공개 요청글에서 환불계좌 확인 (로그인 필요)', link].join('\n');
}


// ===== openWrite =====
function openWrite() {
    // [추가] 새 글 작성 모드로 초기화
    editTargetId = null;
    privateRefundDraftId=null;
    privateRefundSmsDraft=null;
    document.getElementById('pstCat').disabled=false;
    document.querySelector('#modalWrite .modal-head').innerText = "글쓰기";
    document.querySelector('#modalWrite .btn-full').innerText = "등록";

    // 관리자인 경우 공지사항 옵션 표시
    const noticeOpt = document.getElementById('noticeOption');
    if(isAdmin) {
        noticeOpt.style.display = 'block';
    } else {
        noticeOpt.style.display = 'none';
    }
    
    document.getElementById('chkNotice').checked = false;
    
    // 입력창 비우기
    document.getElementById('pstCat').value = "기타";
    document.getElementById('pstTitle').value = "";
    document.getElementById('pstFile').value = "";
    document.getElementById('pstContent').value = "";
    document.getElementById('pstPwd').value = "";
    
    if(currentUser) document.getElementById('pstAuthor').value = currentUser.name;
    else document.getElementById('pstAuthor').value = "";
    toggleFileBox();
    openModal('modalWrite');
}

// ===== savePost =====
async function savePost() {
    const cat = document.getElementById('pstCat').value;
    const title = document.getElementById('pstTitle').value.trim();
    const author = document.getElementById('pstAuthor').value.trim();
    const content = document.getElementById('pstContent').value.trim();
    const pwd = document.getElementById('pstPwd').value.trim();
    const isNotice = document.getElementById('chkNotice').checked;
    
    // [추가] 공지 순서 값 가져오기 (없으면 기본값 10)
    let noticeOrder = parseInt(document.getElementById('pstNoticeOrder').value);
    if(isNaN(noticeOrder)) noticeOrder = 10;

    const fileInput = document.getElementById('pstFile');
    const file = fileInput.files[0];

    if(!title || !author || !content) return alert("제목, 작성자, 내용은 필수입니다.");
    const privateRefundEdit=Boolean(editTargetId&&currPost?.privateRefund);
    const privateRefundNew=!editTargetId&&cat==='취소/환불';
    if(!editTargetId && !pwd && !privateRefundNew) return alert("비밀번호를 입력해주세요.");

    const btn = document.querySelector('#modalWrite .btn-full'); 
    const originText = btn.innerText;
    btn.innerText = "저장 중..."; 
    btn.disabled = true;

    try {
        if(privateRefundEdit||privateRefundNew){
            const draftCenter=privateRefundSmsDraft?.center;
            const center=['국제','능동','동부','원도심'].includes(draftCenter)?draftCenter:currentCenter;
            const international=center==='국제';
            if(!editTargetId&&!privateRefundDraftId)privateRefundDraftId=db.collection('posts').doc().id;
            const postId=editTargetId||privateRefundDraftId;
            const uid=auth.currentUser?.uid;
            const name=currentUser?.uid===uid?currentUser?.name:'회원';
            const draft=privateRefundSmsDraft;
            if(!uid||(draft&&draft.uid!==uid))return alert('다시 로그인하고 취소 요청을 작성해 주세요.');
            watchRefundAccountSession(uid);
            const parsedSlots=parseRefundBookingSlots(content);
            const fallbackSlots=parsedSlots.length?parsedSlots:draft?.slots||[];
            const refundAccount=draft?.account;
            const retainAccount=privateRefundNew&&refundAccount&&readRefundAccount(content)===refundAccount.text;
            const result=await bookingRefundPost('saveRefundPost',{postId,
                edit:privateRefundEdit,title,content,international,center,...(retainAccount?{refundAccount:refundAccount.fields}:{})});
            if(auth.currentUser?.uid!==uid||(privateRefundNew&&privateRefundDraftId!==postId))return;
            if(result?.saved!==true)throw Error('게시글 저장을 확인하지 못했어요. 다시 시도해 주세요.');
            privateRefundDraftId=null;
            privateRefundSmsDraft=null;
            if(privateRefundNew){
                const body=document.getElementById('pstContent');
                if(body)body.value='';
            }
            closeModal('modalWrite');
            loadPosts();
            if(privateRefundNew){
                try{
                    const adminPhone=String(await getAdminPhoneNumber(center)).replace(/[ -]/g,'');
                    if(auth.currentUser?.uid!==uid)return;
                    if(!/^01[016789][0-9]{7,8}$/.test(adminPhone)||adminPhone==='01000000000'){
                        alert('게시글은 등록됐지만 관리자 문자 번호가 설정되지 않았어요.');
                    }else{
                        const slots=Array.isArray(result?.slots)&&result.slots.length?result.slots:fallbackSlots;
                        openRefundRequestSmsPreview(refundRequestSms(postId,name,slots,center),adminPhone,uid);
                    }
                }catch(_){alert('게시글은 등록됐지만 문자 미리보기를 열지 못했어요.');}
            }else alert(privateRefundEdit?'수정되었습니다.':'등록되었습니다.');
            return;
        }
        let fileUrl = null;
        let fileName = null;

        if (file) {
            const storageRef = storage.ref().child('board_files/' + Date.now() + '_' + file.name);
            await storageRef.put(file);
            fileUrl = await storageRef.getDownloadURL();
            fileName = file.name;
        }

        const data = {
            category: cat,  
            title, author, content,
            isNotice: (isAdmin && isNotice) ? true : false,
            // [추가] 순서 저장 (일반글은 자동으로 큰 숫자 999 부여해서 뒤로 밀기)
            noticeOrder: (isAdmin && isNotice) ? noticeOrder : 999, 
            uid: currentUser ? currentUser.uid : null 
        };

        if(pwd) {
            const hPw = await hashPassword(pwd);
            data.pwd = hPw;
        }

        if (fileUrl) {
            data.fileUrl = fileUrl;
            data.fileName = fileName;
        }

        if(editTargetId) {
            if(cat==='취소/환불'||currPost?.category==='취소/환불')throw Error('기존 취소/환불 글은 이 화면에서 수정할 수 없어요. 필요한 경우 새 비밀글을 등록해 주세요.');
            await db.collection("posts").doc(editTargetId).update(data);
            alert("수정되었습니다.");
        } else {
            data.at = new Date();
            const viewer=auth.currentUser?.uid;
            const proof=await requestBoardAuthor('stamp').catch(()=>null);
            if(!viewer||auth.currentUser?.uid!==viewer)throw new Error('로그인 계정이 바뀌었어요. 다시 시도해 주세요.');
            const ref=proof?.id&&/^[A-Za-z0-9_-]{24}$/.test(proof.id)&&typeof proof.proof==='string'
                ? db.collection('posts').doc(proof.id):db.collection('posts').doc();
            if(proof?.id===ref.id)data.contactProof=proof.proof;
            await ref.set(data);
            alert("등록되었습니다.");
        }
        
        closeModal('modalWrite');
        loadPosts(); 
        
    } catch(e) { 
        console.error(e);
        alert("오류: " + e.message); 
    } finally {
        btn.innerText = originText;
        btn.disabled = false;
        fileInput.value = ""; 
    }
}

// ===== tryEditPost =====
async function tryEditPost() {
    if(currPost?.privateRefund){
        if(!currPost.own)return alert('작성자만 본문과 환불 계좌를 수정할 수 있어요.');
        return openEditForm();
    }
    // 1. 관리자는 프리패스
    if(isAdmin) {
        openEditForm();
        return;
    }

    // 2. 일반 사용자는 비밀번호 확인
    const pw = prompt("글 작성 시 입력한 비밀번호를 입력하세요");
    if(!pw) return;

    try {
        const hPw = await hashPassword(pw);
        if(hPw === currPost.pwd) {
            openEditForm(); // 비밀번호 일치 시 수정창 열기
        } else {
            alert("비밀번호가 일치하지 않습니다.");
        }
    } catch(e) {
        alert("오류 발생: " + e.message);
    }
}

// ===== openEditForm =====
function openEditForm() {
    closeModal('modalView'); 
    
    editTargetId = currPostId;
    document.getElementById('pstCat').disabled=Boolean(currPost.privateRefund);
    document.getElementById('pstFile').value = "";
    document.querySelector('#modalWrite .modal-head').innerText = "글 수정하기";
    document.querySelector('#modalWrite .btn-full').innerText = "수정 저장";

    document.getElementById('pstCat').value = currPost.category || "자유";
    document.getElementById('pstTitle').value = currPost.title;
    document.getElementById('pstAuthor').value = currPost.author;
    document.getElementById('pstContent').value = currPost.content;
    document.getElementById('chkNotice').checked = currPost.isNotice || false;
    
    // [추가] 저장된 순서가 있으면 불러오고, 없으면 1로 설정
    document.getElementById('pstNoticeOrder').value = currPost.noticeOrder || 1;
    
    document.getElementById('pstPwd').value = ""; 
    document.getElementById('pstPwd').placeholder = "변경하려면 입력 (비워두면 기존 유지)";

    const noticeOpt = document.getElementById('noticeOption');
    if(isAdmin) noticeOpt.style.display = 'block';
    else noticeOpt.style.display = 'none';

    toggleFileBox();
    openModal('modalWrite');
}

// ===== filterBoard =====
function filterBoard(cat, btn) {
    currentBoardFilter = cat;

    // 버튼 스타일 변경
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    if(btn) btn.classList.add('active');

    // 필터가 바뀌면 1페이지부터 다시 로드
    loadPosts(false); 
}

// ===== loadPosts =====
function loadPosts(isPageMove = false) {
    const list = document.getElementById('postList');
    if (!list) return;

    const loadSeq = ++boardLoadSeq;
    const activeFilter = currentBoardFilter;

    if (!isPageMove) {
        boardCurrentPage = 1;
        boardPageSnapshots = [];
    }

    fixedNoticeIds.clear();
    renderListState(list, {kind:'loading',title:'게시글을 불러오고 있어요',detail:'잠시만 기다려 주세요.'});

    // 게시글 전체 개수 계산용 전체 get()은 읽기 과금이 커서 제거합니다.
    const noticePromise = db.collection("posts")
        .where("isNotice", "==", true)
        .limit(10)
        .get();

    Promise.all([noticePromise])
        .then(([noticeSnap]) => {
            if (loadSeq !== boardLoadSeq) return;

            list.innerHTML = "";

            let notices = [];
            noticeSnap.forEach(doc => {
                notices.push({ id: doc.id, ...doc.data() });
            });

            notices.sort((a, b) => {
                const orderA = (a.noticeOrder !== undefined) ? Number(a.noticeOrder) : 99;
                const orderB = (b.noticeOrder !== undefined) ? Number(b.noticeOrder) : 99;

                if (orderA !== orderB) return orderA - orderB;

                const dateA = a.at && a.at.seconds ? a.at.seconds : 0;
                const dateB = b.at && b.at.seconds ? b.at.seconds : 0;
                return dateB - dateA;
            });

            notices.forEach(d => {
                const showNotice = (activeFilter === 'all') || d.category === activeFilter || d.category === '공지';
                if (!showNotice) return;

                const fakeDoc = { id: d.id, data: () => d };
                renderOnePost(fakeDoc, list, true);
                fixedNoticeIds.add(d.id);
            });

            if (fixedNoticeIds.size === 0) renderListState(list, {kind:'loading',title:'게시글을 불러오고 있어요',detail:'잠시만 기다려 주세요.'});
            fetchNormalPosts(list, loadSeq, activeFilter);
        })
        .catch(err => {
            if (loadSeq !== boardLoadSeq) return;
            console.error('공지글 로딩 실패:', err);
            list.innerHTML = "";
            renderListState(list, {kind:'loading',title:'게시글을 불러오고 있어요',detail:'잠시만 기다려 주세요.'});
            fetchNormalPosts(list, loadSeq, activeFilter, true);
        });
}

// ===== fetchNormalPosts =====
function fetchNormalPosts(list, loadSeq, activeFilter, noticeFailed = false) {
    let query = db.collection("posts");

    if (activeFilter !== 'all') {
        query = query.where("category", "==", activeFilter);
    }

    query = query.orderBy("at", "desc").limit(boardPageSize);

    if (boardCurrentPage > 1 && boardPageSnapshots[boardCurrentPage - 2]) {
        query = query.startAfter(boardPageSnapshots[boardCurrentPage - 2]);
    }

    query.get().then(snap => {
        if (loadSeq !== boardLoadSeq) return;

        if(!snap.empty) {
            boardPageSnapshots[boardCurrentPage - 1] = snap.docs[snap.docs.length - 1];
        }

        list.querySelectorAll('.app-list-state').forEach(state => state.remove());
        list.setAttribute('aria-busy','false');list.dataset.listState = 'ready';
        if (noticeFailed) renderListState(list, {kind:'error',title:'공지사항을 불러오지 못했어요',detail:'아래 게시글은 확인할 수 있어요. 공지사항은 다시 불러와 주세요.',actionLabel:'다시 불러오기',action:() => loadPosts(true),append:true});
        let renderedCount = 0;
        const refundCards = new Map();
        snap.forEach(doc => {
            if (fixedNoticeIds.has(doc.id)) return;
            const card=renderOnePost(doc, list, false);
            if(isAdmin&&doc.data().privateRefund===true&&/^[A-Za-z0-9]{20}$/.test(doc.id))refundCards.set(doc.id,card);
            renderedCount++;
        });

        if (!noticeFailed && fixedNoticeIds.size === 0 && renderedCount === 0) {
            renderListState(list, {kind:'empty',title:'아직 게시글이 없어요',detail:activeFilter === 'all' ? '궁금한 점이나 요청사항을 남겨 주세요.' : '선택한 분류에 등록된 글이 없어요.',actionLabel:'문의 작성',action:() => openWrite()});
        }

        updateBoardPageUI(snap.size);
        void fillAdminRefundRows(list,loadSeq,refundCards);

    }).catch(err => {
        if (loadSeq !== boardLoadSeq) return;
        console.error('게시글 로딩 실패:',err);
        updateBoardPageUI(0);
        renderListState(list, {kind:'error',title:'게시글을 불러오지 못했어요',detail:'연결 상태를 확인한 뒤 다시 시도해 주세요.',actionLabel:'다시 불러오기',action:() => loadPosts(true),append:fixedNoticeIds.size > 0});
    });
}

const refundStatusSaving = new Set();

function refundStatusLabel(completed) {
    return completed ? '환불 완료' : '처리 대기';
}

function setRefundStatusBadge(badge, completed) {
    badge.textContent=refundStatusLabel(completed);
    badge.className='refund-state '+(completed?'refund-state-done':'refund-state-pending');
    badge.hidden=false;
}

async function fillAdminRefundRows(list, loadSeq, cards) {
    const viewer=auth.currentUser?.uid;
    if(!isAdmin||!viewer||!cards.size||typeof bookingRefundPost!=='function')return;
    const current=()=>isAdmin&&auth.currentUser?.uid===viewer&&loadSeq===boardLoadSeq;
    try{
        const result=await bookingRefundPost('adminRefundRows',{postIds:[...cards.keys()]});
        if(!current())return;
        for(const row of result?.rows||[]){
            const card=cards.get(row.id);
            if(!card?.isConnected||!list.contains(card))continue;
            const author=card.querySelector('[data-board-author]');
            setBoardAuthorTrigger(author,row.id,row.author||'회원');
            author.dataset.refundAdminAuthor='true';
            setRefundStatusBadge(card.querySelector('[data-refund-state]'),row.completed===true);
        }
    }catch(_){
        if(current())for(const card of cards.values()){
            const author=card.querySelector('[data-board-author]');
            author.dataset.refundAdminAuthor='true';
            const badge=card.querySelector('[data-refund-state]');
            badge.textContent='상태 확인 안 됨';
            badge.hidden=false;
        }
    }
}

function clearAdminRefundRows() {
    resetBoardAuthorMenu();
    closeManualMemberNotice();
    clearManualSentNotices();
    for(const id of ['openAdminSentNotice','bookingPushSentNotice']){const el=document.getElementById(id);if(el)el.hidden=true;}
    clearBoardCommentContact();
    const detailAuthor=document.getElementById('vAuthor');
    if(detailAuthor)detailAuthor.textContent=detailAuthor.textContent;
    for(const author of document.querySelectorAll('[data-board-author]'))author.textContent=author.textContent;
    ++boardLoadSeq;
    for(const marker of document.querySelectorAll('[data-refund-admin-author]')){
        marker.textContent='회원';
        delete marker.dataset.refundAdminAuthor;
        const badge=marker.parentElement.querySelector('[data-refund-state]');
        badge.hidden=true;
        badge.textContent='';
    }
    const controls=document.getElementById('refundAdminControls');
    if(controls)controls.hidden=true;
    if(currPost?.privateRefund&&currPost.canCopyRefund===true){
        currPost=null;
        currPostId=null;
        document.getElementById('vAuthor').textContent='';
        document.getElementById('vContent').textContent='';
        const copy=document.getElementById('copyRefundAccount');
        copy.hidden=true;
        copy.onclick=null;
        document.getElementById('copyRefundStatus').textContent='';
        closeModal('modalView');
    }
}

function renderRefundAdminControls(id, post) {
    const controls=document.getElementById('refundAdminControls');
    if(!controls)return;
    const button=document.getElementById('refundAdminAction');
    const badge=document.getElementById('refundAdminState');
    const feedback=document.getElementById('refundAdminFeedback');
    controls.hidden=true;
    button.onclick=null;
    button.disabled=false;
    feedback.textContent='';
    const viewer=auth.currentUser?.uid;
    if(!viewer||!isAdmin||!post.privateRefund||post.canCopyRefund!==true||typeof post.refundCompleted!=='boolean')return;
    const current=()=>isAdmin&&auth.currentUser?.uid===viewer&&currPostId===id&&currPost===post;
    const refresh=()=>{
        setRefundStatusBadge(badge,post.refundCompleted);
        button.textContent=post.refundCompleted?'처리 대기로 되돌리기':'환불 완료로 표시';
        button.disabled=refundStatusSaving.has(id);
    };
    controls.hidden=false;
    refresh();
    button.onclick=async()=>{
        if(!current()||refundStatusSaving.has(id))return;
        const completed=!post.refundCompleted;
        if(!confirm(completed?'이미 송금하셨나요? 이 버튼은 글에 환불 완료를 표시할 뿐, 돈을 보내지 않습니다.':'이 글의 표시를 처리 대기로 되돌릴까요? 송금 내역에는 영향이 없습니다.'))return;
        refundStatusSaving.add(id);
        refresh();
        feedback.textContent='저장하는 중…';
        try{
            const result=await bookingRefundPost('setRefundCompleted',{postId:id,completed});
            if(typeof result?.completed!=='boolean')throw new Error('unknown status');
            if(isAdmin&&auth.currentUser?.uid===viewer)loadPosts(true);
            if(current()){
                post.refundCompleted=result.completed;
                feedback.textContent='저장했어요.';
            }else if(isAdmin&&auth.currentUser?.uid===viewer&&currPostId===id&&currPost?.privateRefund){
                currPost.refundCompleted=result.completed;
            }
        }catch(_){
            if(current())feedback.textContent='상태를 저장하지 못했어요. 다시 시도해 주세요.';
        }finally{
            refundStatusSaving.delete(id);
            if(current())refresh();
            else if(isAdmin&&auth.currentUser?.uid===viewer&&currPostId===id&&currPost?.privateRefund)
                renderRefundAdminControls(id,currPost);
        }
    };
}

// ===== renderOnePost =====
function renderOnePost(doc, listElement, isFixedNotice) {
    const p = { id: doc.id, ...doc.data() };
    
    // 배지 스타일 설정
    let badgeClass = "cat-free"; // 기본 회색
    let badgeText = p.category || "기타";
    let cardClass = "post-card";
    
    if (isFixedNotice) {
        badgeClass = "cat-notice";
        cardClass += " notice-card";
        badgeText = "공지";
    } else if (p.category === "취소/환불") {
        badgeClass = "cat-cancel";
    } else if (p.category === "단체대관") {
        badgeClass = "cat-etc"; // 노란색 계열 (혹은 원하시는 색상)
    }

    // [핵심] 비밀글 처리 로직
    // 공지사항은 누구나 볼 수 있음. 그 외(단체대관, 취소환불 등)는 모두 비밀글
    let isSecret = !isFixedNotice; 
    let displayTitle = p.title;
    let lockIcon = "";

    // 관리자가 아니면 제목 가리기
    if (isSecret && !isAdmin) {
        displayTitle = "🔒 비밀글입니다.";
        lockIcon = "🔒 ";
    } else if (isSecret && isAdmin) {
        // 관리자는 자물쇠 표시는 보되 제목은 다 보임
        displayTitle = "🔒 " + p.title;
    }

    // 날짜 포맷
    let dateStr = "";
    if(p.at && p.at.seconds) {
        const d = new Date(p.at.seconds*1000);
        const today = new Date();
        if(d.toDateString() === today.toDateString()) {
            dateStr = d.toLocaleTimeString([], {hour: '2-digit', minute:'2-digit'});
        } else {
            dateStr = d.toLocaleDateString();
        }
    }

    const div = document.createElement('div');
    div.className = cardClass;
    
    // 공지사항 강조 스타일
    if(isFixedNotice) {
        div.style.backgroundColor = "#fff5f5"; 
        div.style.borderLeft = "4px solid #ef4444";
    }

    div.innerHTML = `
        <div style="font-weight:700;margin-bottom:6px; display:flex; align-items:center;">
            <span class="cat-badge ${badgeClass}">${badgeText}</span>
            <span style="flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:${isSecret && !isAdmin ? '#94a3b8' : '#333'}">
                ${displayTitle}
            </span>
        </div>
        <div style="font-size:0.8rem;color:#94a3b8; display:flex; justify-content:space-between;">
            <span class="board-post-byline"><span data-board-author></span><span class="refund-state" data-refund-state hidden></span></span> <span>${dateStr}</span>
        </div>`;
    
    const author=typeof p.author==='string'?p.author.trim():'';
    const authorNode=div.querySelector('[data-board-author]');
    if(canUseBoardAuthorMenu()&&!p.privateRefund)setBoardAuthorTrigger(authorNode,p.id,author||'작성자 미표시');
    else authorNode.textContent=p.privateRefund===true?'회원':author?author.slice(0,1)+'**':'작성자 미표시';

    // [중요] 클릭 시 비밀번호 체크 함수 호출
    div.onclick = () => checkSecretAndShow(p.id, p, isSecret);
    
    listElement.appendChild(div);
    return div;
}

// ===== changeBoardPageSize =====
function changeBoardPageSize() {
    boardPageSize = parseInt(document.getElementById('selBoardPageSize').value);
    loadPosts(false);
}

// ===== nextBoardPage =====
function nextBoardPage() {
    boardCurrentPage++;
    loadPosts(true);
}

// ===== prevBoardPage =====
function prevBoardPage() {
    if (boardCurrentPage > 1) {
        boardCurrentPage--;
        loadPosts(true);
    }
}

// ===== updateBoardPageUI =====
function updateBoardPageUI(currentFetchSize) {
    const btnPrev = document.getElementById('btnPrevBoard');
    const btnNext = document.getElementById('btnNextBoard');
    const txtInfo = document.getElementById('txtBoardPageInfo');

    // 전체 게시글 개수 계산을 하지 않고 현재 페이지 기준으로만 표시합니다.
    txtInfo.innerText = `${boardCurrentPage} 페이지`;

    btnPrev.disabled = (boardCurrentPage === 1);
    btnPrev.style.opacity = (boardCurrentPage === 1) ? 0.5 : 1;

    const isEnd = (typeof currentFetchSize === 'number') ? currentFetchSize < boardPageSize : false;
    btnNext.disabled = isEnd;
    btnNext.style.opacity = isEnd ? 0.5 : 1;
}

// ===== renderFilteredPosts =====
function renderFilteredPosts() {
    const list = document.getElementById('postList');
    list.innerHTML = "";

    // [중요] 공지사항(isNotice=true)과 일반글을 분리합니다.
    let notices = postsCache.filter(p => p.isNotice);
    let normals = postsCache.filter(p => !p.isNotice);

    // 필터가 선택되었을 때 일반글만 필터링 (공지사항은 항상 보여줌)
    if(currentBoardFilter !== 'all') {
        normals = normals.filter(p => p.category === currentBoardFilter);
    }

    // 공지사항을 먼저 합치고 그 뒤에 일반글을 붙입니다.
    const finals = [...notices, ...normals];

    if(finals.length === 0) {
        list.innerHTML="<p style='text-align:center;color:#b2bec3;margin-top:20px;'>작성된 글이 없습니다.</p>";
        return;
    }

    finals.forEach(p => {
        // 배지 스타일 결정
        let badgeClass = "cat-free";
        let cardClass = "post-card";

        if(p.isNotice) {
            badgeClass = "cat-notice"; // 빨간 배지
            cardClass += " notice-card"; // 빨간 테두리 카드
        } else if(p.category === "취소/환불") {
            badgeClass = "cat-cancel";
        } else if(p.category === "기타") {
            badgeClass = "cat-etc";
        }

        const div = document.createElement('div');
        div.className = cardClass;
        div.innerHTML = `
            <div style="font-weight:700;margin-bottom:6px;">
                <span class="cat-badge ${badgeClass}">${p.category || '자유'}</span>
                ${p.title}
            </div>
            <div style="font-size:0.8rem;color:#94a3b8; display:flex; justify-content:space-between;">
                <span>${p.author}</span>
                <span>${new Date(p.at.seconds*1000).toLocaleDateString()}</span>
            </div>`;
        div.onclick = () => showPost(p.id, p);
        list.appendChild(div);
    });
}

// ===== renderPostItem =====
function renderPostItem(container, id, d, isNotice) {
        const div = document.createElement('div'); 
        div.className = isNotice ? "post-card notice-card" : "post-card";
        
        let titleHtml = d.title;
        if(isNotice) titleHtml = `<span class="notice-badge">공지</span> ` + titleHtml;
        
        div.innerHTML = `<div style="font-weight:700;margin-bottom:6px;">${titleHtml}</div>
                         <div style="font-size:0.8rem;color:#94a3b8;">${d.author}</div>`;
        div.onclick = () => showPost(id, d);
        container.appendChild(div);
    }

function readRefundAccount(content) {
    const lines=typeof content==='string'?content.split(/\r?\n/):[];
    const values=lines.map(line=>line.match(/^\s*환불\s*계좌(?:\s*정보)?\s*[:：]\s*(.+?)\s*$/)?.[1]).filter(Boolean);
    return values.length===1&&values[0].length<=160&&/[0-9]{3}/.test(values[0])?values[0]:'';
}

async function showPrivateRefundPost(id){
    const uid=auth.currentUser?.uid;
    const post=await bookingRefundPost('refundPost',{postId:id});
    if(uid!==auth.currentUser?.uid)return;
    showPost(id,post);
}

// Contact actions never match a member by the displayed name.
let boardAuthorRequest=0;
function canUseBoardAuthorMenu(){
    const uid=auth.currentUser?.uid;
    return Boolean(isAdmin&&uid&&currentUser?.uid===uid);
}
async function requestBoardAuthor(action,postId){
    const account=auth.currentUser;
    if(!account)throw new Error('로그인 후 이용해 주세요.');
    if(APP_ENV.isDevelopment){
        if(action==='stamp')return {};
        throw new Error('로컬 환경에서는 실제 회원 정보를 조회하지 않습니다.');
    }
    const token=await account.getIdToken();
    const response=await fetch('/board-author',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
        body:JSON.stringify({action,postId}),cache:'no-store',signal:AbortSignal.timeout(action==='stamp'?4000:12000)});
    if(!response.ok)throw new Error(response.status===403?'관리자만 이용할 수 있어요.':'작성자 정보를 확인하지 못했어요. 잠시 뒤 다시 시도해 주세요.');
    return response.json();
}
function resetBoardAuthorMenu(){
    ++boardAuthorRequest;
    const modal=document.getElementById('boardAuthorMenu');
    if(!modal)return;
    if(modal.open)modal.close();
    for(const id of ['boardAuthorSms','boardAuthorCall']){
        const link=document.getElementById(id);
        link.removeAttribute('href');
        link.hidden=true;
    }
    document.getElementById('boardAuthorHistory').onclick=null;
    for(const id of ['Back','Close','Upcoming','Past'])document.getElementById('boardAuthor'+id).onclick=null;
    document.getElementById('boardAuthorRows').replaceChildren();
    document.getElementById('boardAuthorContactStatus').textContent='';
}
function setBoardAuthorTrigger(node,id,label){
    node.replaceChildren();
    if(!canUseBoardAuthorMenu()||!id||!label){
        node.textContent=label;
        return;
    }
    const button=document.createElement('button');
    button.type='button';
    button.className='board-author-trigger';
    button.textContent=label;
    button.setAttribute('aria-haspopup','dialog');
    button.setAttribute('aria-label',label+' 작성자 메뉴');
    button.onclick=event=>{
        event.stopPropagation();
        if(canUseBoardAuthorMenu())void openBoardAuthorMenu(id,label);
    };
    node.appendChild(button);
}
function boardAuthorFormatTime(raw){
    const text=String(raw??'');
    const match=/^(\d{1,2})(?::([0-5]\d))?$/.exec(text);
    if(!match||Number(match[1])>23)return text||'시간 미표시';
    const hour=Number(match[1]), minute=match[2]||'00';
    return String(hour).padStart(2,'0')+':'+minute+'–'+String(hour+1).padStart(2,'0')+':'+minute;
}
function boardAuthorDateGroups(rows,mode,today){
    const selected=(Array.isArray(rows)?rows:[]).filter(row=>row&&/^\d{4}-\d{2}-\d{2}$/.test(row.date)&&
        (mode==='upcoming'?row.date>=today:row.date<today));
    selected.sort((a,b)=>(mode==='upcoming'?a.date.localeCompare(b.date):b.date.localeCompare(a.date))||
        String(a.time).localeCompare(String(b.time),'ko',{numeric:true})||String(a.court).localeCompare(String(b.court),'ko',{numeric:true}));
    const groups=new Map();
    for(const row of selected){
        if(!groups.has(row.date))groups.set(row.date,[]);
        groups.get(row.date).push(row);
    }
    return groups;
}
function renderBoardAuthorCards(container,rows,mode,limited,today){
    container.replaceChildren();
    const message=(text,className='ba-history-message')=>{
        const p=document.createElement('p');p.className=className;p.textContent=text;container.appendChild(p);
    };
    const groups=boardAuthorDateGroups(rows,mode,today);
    if(!groups.size)message(mode==='upcoming'?'예정된 예약이 없어요.':'지난 예약 내역이 없어요.');
    for(const [date,slots] of groups){
        const section=document.createElement('section');section.className='ba-day';
        const heading=document.createElement('h3');
        const dayValue=new Date(date+'T00:00:00Z');
        const weekday=Number.isFinite(dayValue.getTime())?new Intl.DateTimeFormat('ko-KR',{weekday:'short',timeZone:'UTC'}).format(dayValue):'';
        heading.textContent=date+(weekday?' ('+weekday+')':'');
        const count=document.createElement('small');count.textContent=slots.length+'타임';heading.appendChild(count);
        section.appendChild(heading);
        for(const slot of slots){
            const item=document.createElement('div');item.className='ba-slot';
            const info=document.createElement('span');info.className='ba-slot-info';
            const court=/^\d+$/.test(slot.court)?slot.court+'코트':(slot.court||'코트 미표시');
            info.textContent=court+' · '+boardAuthorFormatTime(slot.time);
            const badge=document.createElement('span');badge.className='ba-slot-status';
            const states={
                PENDING:['가예약 · 승인 대기','pending'],
                BOOKED:mode==='upcoming'?['예약 확정','confirmed']:['이용 완료','past'],
                FIXED:['정기 대관','confirmed'],CANCELED:['취소','canceled'],CANCELLED:['취소','canceled'],EXPIRED:['만료','canceled']
            };
            const [label,kind]=Object.hasOwn(states,slot.status)?states[slot.status]:['상태 미표시','past'];
            badge.textContent=label;badge.dataset.kind=kind;
            item.appendChild(info);item.appendChild(badge);section.appendChild(item);
        }
        container.appendChild(section);
    }
    if(limited)message('예약이 많아 일부 내역만 표시됩니다.','ba-limit');
}
async function openBoardAuthorMenu(id,label){
    if(!canUseBoardAuthorMenu())return;
    resetBoardAuthorMenu();
    const el=id=>document.getElementById('boardAuthor'+id);
    const dialog=el('Menu'), status=el('ContactStatus'), history=el('History'), rows=el('Rows');
    const sms=el('Sms'), call=el('Call'), upcoming=el('Upcoming'), past=el('Past');
    const notify=el('Notice');
    const viewer=auth.currentUser.uid, seq=boardAuthorRequest;
    const active=()=>dialog.open&&seq===boardAuthorRequest&&canUseBoardAuthorMenu()&&auth.currentUser?.uid===viewer;
    const today=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Seoul',year:'numeric',month:'2-digit',day:'2-digit'})
        .formatToParts(new Date()).filter(p=>['year','month','day'].includes(p.type));
    const parts=Object.fromEntries(today.map(p=>[p.type,p.value]));
    const day=parts.year+'-'+parts.month+'-'+parts.day;
    let view='contact', mode='upcoming', data=null, loading=false, errorText='';
    const showView=next=>{
        view=next;
        const reservation=next==='history';
        el('Contact').hidden=reservation;
        el('HistoryPanel').hidden=!reservation;
        el('Back').hidden=!reservation;
        el('Context').textContent=reservation?'장유 국제테니스장 · 조회 전용':'게시판 · 작성자';
        el('Title').textContent=reservation?label+'님의 예약 내역':label+' 작성자 메뉴';
        el('Content').scrollTop=0;
    };
    const paint=()=>{
        if(!active()||view!=='history')return;
        upcoming.setAttribute('aria-pressed',String(mode==='upcoming'));
        past.setAttribute('aria-pressed',String(mode==='past'));
        if(data&&!data.unlinked){renderBoardAuthorCards(rows,data.rows,mode,data.limited,day);return;}
        rows.replaceChildren();
        const p=document.createElement('p');p.className='ba-history-message';
        p.textContent=data?.unlinked?'작성자 계정이 확인되지 않아 예약을 조회할 수 없어요.':errorText||'예약 내역을 불러오고 있어요…';
        rows.appendChild(p);
        if(errorText){
            const retry=document.createElement('button');retry.type='button';retry.className='ba-retry';
            retry.textContent='다시 불러오기';retry.onclick=()=>void loadHistory();rows.appendChild(retry);
        }
    };
    async function loadHistory(){
        if(!active()||loading||data)return;
        loading=true;errorText='';paint();
        try{const result=await requestBoardAuthor('history',id);if(active())data=result;}
        catch(error){if(active())errorText=error.message;}
        finally{loading=false;paint();}
    }
    showView('contact');
    status.textContent='연락처 확인 중…';
    history.hidden=false;
    history.disabled=false;
    dialog.onclose=()=>{if(!dialog.open)resetBoardAuthorMenu();};
    el('Close').onclick=()=>dialog.close();
    dialog.showModal();
    if(notify){notify.hidden=false;notify.onclick=()=>{if(active())void openManualMemberNotice('post',id);};}
    history.onclick=()=>{
        if(!active())return;
        mode='upcoming';showView('history');paint();upcoming.focus();
        void loadHistory();
    };
    upcoming.onclick=()=>{if(active()){mode='upcoming';paint();el('Content').scrollTop=0;}};
    past.onclick=()=>{if(active()){mode='past';paint();el('Content').scrollTop=0;}};
    el('Back').onclick=()=>{if(active()){showView('contact');if(history.hidden)el('Close').focus();else history.focus();}};
    for(const link of [sms,call])link.onclick=event=>{if(!active())event.preventDefault();};
    try{
        const result=await requestBoardAuthor('contact',id);
        if(!active())return;
        if(result.unlinked){
            status.textContent='작성자 계정이 확인되지 않은 글이에요. 이름만으로 회원을 연결하지 않습니다.';
            history.hidden=true;
            if(notify)notify.hidden=true;
        }else if(/^0\d{8,10}$/.test(result.phone||'')){
            sms.href='sms:'+result.phone;
            call.href='tel:'+result.phone;
            sms.hidden=call.hidden=false;
            status.textContent=(result.name&&result.name!==label?'등록 회원: '+result.name+' · ':'')+'등록 연락처로 문자나 전화를 열 수 있어요.';
        }else status.textContent='이 회원의 등록 연락처가 없어요.';
    }catch(error){if(active())status.textContent=error.message;}
}


let manualSentSeq=0;
const manualNoticeDeliveryLabel=Object.freeze({
    queued:'푸시 처리 대기',sending:'푸시 처리 중',accepted:'푸시 서버 수락 · 기기 도착 미확인',
    partial:'일부 기기 푸시 실패 · 도착 미확인',failed:'푸시 발송 실패',
    inbox_only:'푸시 미발송 · 알림함에만 저장',quiet_hours:'방해 금지 · 알림함에만 저장',
    inbox_member_off:'푸시 미발송 · 예약자 앱 알림 설정 꺼짐',
    inbox_service_off:'푸시 미발송 · 푸시 서비스 꺼짐',
    inbox_no_device:'푸시 미발송 · 받는 회원의 알림 허용 기기 없음',
    unknown:'푸시 상태 확인 불가'
});
const manualDeliveryLabel=state=>Object.hasOwn(manualNoticeDeliveryLabel,state)?manualNoticeDeliveryLabel[state]:manualNoticeDeliveryLabel.unknown;
function clearManualSentNotices(){
    ++manualSentSeq;
    const dialog=document.getElementById('manualSentNoticeDialog');
    if(!dialog)return;
    if(dialog.open)dialog.close();
    document.getElementById('manualSentNoticeRows').replaceChildren();
    document.getElementById('manualSentNoticeStatus').textContent='';
}
async function openManualSentNotices(){
    if(!canUseBoardAuthorMenu())return;
    const dialog=document.getElementById('manualSentNoticeDialog'), rows=document.getElementById('manualSentNoticeRows');
    const status=document.getElementById('manualSentNoticeStatus'), reload=document.getElementById('manualSentNoticeReload');
    if(!dialog)return;
    const seq=++manualSentSeq,viewer=auth.currentUser.uid;
    const active=()=>dialog.open&&seq===manualSentSeq&&canUseBoardAuthorMenu()&&auth.currentUser?.uid===viewer;
    document.getElementById('manualSentNoticeClose').onclick=()=>dialog.close();
    dialog.onclose=()=>{if(!dialog.open)clearManualSentNotices();};
    reload.onclick=()=>void openManualSentNotices();
    reload.disabled=true;
    rows.replaceChildren();
    status.textContent='보낸 알림을 불러오는 중…';
    if(!dialog.open)dialog.showModal();
    try{
        const result=await manualMemberNoticeRequest({action:'manualSent'});
        if(!active())return;
        const entries=Array.isArray(result.entries)?result.entries:[];
        status.textContent=entries.length?'내가 보낸 최근 알림 '+entries.length+'건':'아직 표시할 보낸 알림이 없어요.';
        for(const row of entries){
            const item=document.createElement('article');item.className='ba-day';
            const title=document.createElement('h3');title.textContent=row.name+'님';
            const stamp=document.createElement('small');stamp.textContent=new Date(row.at).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
            title.appendChild(stamp);item.appendChild(title);
            const text=document.createElement('p');text.className='ba-sent-body';text.textContent=row.body;item.appendChild(text);
            const state=document.createElement('p');state.className='ba-sent-state';state.textContent='알림함 저장 · '+manualDeliveryLabel(row.delivery);
            item.appendChild(state);rows.appendChild(item);
        }
    }catch(error){if(active())status.textContent=error.message;}
    finally{if(active())reload.disabled=false;}
}

let manualMemberNoticeSeq=0;
function closeManualMemberNotice(){
    ++manualMemberNoticeSeq;
    const d=document.getElementById('manualMemberNotice');
    if(!d)return;
    if(d.open)d.close();
    document.getElementById('manualMemberNoticeMessage').value='';
    const sms=document.getElementById('manualMemberNoticeSms');
    sms.removeAttribute('href');
    sms.onclick=null;
    sms.hidden=true;
}
async function manualMemberNoticeRequest(payload){
    const account=auth.currentUser;
    if(!canUseBoardAuthorMenu()||!account)throw new Error('관리자만 이용할 수 있어요.');
    if(APP_ENV.isDevelopment)throw new Error('테스트 화면에서는 실제 알림을 보내지 않습니다.');
    const token=await account.getIdToken();
    if(auth.currentUser?.uid!==account.uid||!canUseBoardAuthorMenu())throw new Error('로그인 상태가 바뀌었어요.');
    const response=await fetch('/board-author',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
        body:JSON.stringify(payload),cache:'no-store',signal:AbortSignal.timeout(23000)});
    if(!response.ok){
        const error=new Error(({400:'내용을 확인하거나 알림 창을 다시 열어 주세요.',401:'관리자 계정으로 다시 로그인해 주세요.',
            403:'관리자만 이용할 수 있어요.',409:'받는 회원이 바뀌었어요. 창을 다시 열어 확인해 주세요.',
            429:'잠시 후 다시 시도해 주세요.'})[response.status]||'저장 여부를 확인하지 못했어요. 같은 창에서 다시 시도해 주세요.');
        error.http=response.status;
        throw error;
    }
    return response.json();
}
async function openManualMemberNotice(scope,refId,options={}){
    if(!canUseBoardAuthorMenu())return;
    closeManualMemberNotice();
    const $=suffix=>document.getElementById('manualMemberNotice'+suffix);
    const dialog=$(''),name=$('Recipient'),message=$('Message'),feedback=$('Status'),send=$('Send'),sms=$('Sms');
    const sender=auth.currentUser.uid, seq=manualMemberNoticeSeq;
    const active=()=>dialog.open&&seq===manualMemberNoticeSeq&&auth.currentUser?.uid===sender&&canUseBoardAuthorMenu();
    const nonce=Array.from(crypto.getRandomValues(new Uint8Array(16)),n=>n.toString(16).padStart(2,'0')).join('');
    const defaultMessage=typeof options.message==='string'?options.message.slice(0,500):'';
    name.textContent='받는 회원 확인 중…';
    feedback.textContent='';
    message.value=defaultMessage;
    message.readOnly=false;
    send.disabled=true;
    send.hidden=false;
    send.onclick=null;
    $('Close').onclick=()=>dialog.close();
    dialog.onclose=()=>{if(!dialog.open)closeManualMemberNotice();};
    const phone=String(options.smsPhone||'').trim().replace(/[\s()-]/g,'').replace(/^\+82/,'0');
    if(/^0\d{8,10}$/.test(phone)){
        const separator=/iphone|ipad|ipod/i.test(navigator.userAgent)?'&':'?';
        // Keep the existing SMS alternative separate; opening it never queues an app notice.
        sms.href='sms:'+phone+separator+'body='+encodeURIComponent(typeof options.smsMessage==='string'?options.smsMessage:defaultMessage);
        sms.hidden=false;
        sms.onclick=e=>{if(!active())e.preventDefault();};
    }
    dialog.showModal();
    let target=null,blocked=false;
    const sync=()=>{send.disabled=!target||blocked||!message.value.trim();};
    message.oninput=sync;
    if(!refId){name.textContent='예약에 연결된 회원을 확인할 수 없어요.';return;}
    try{
        target=await manualMemberNoticeRequest({action:'manualPreview',scope,refId});
        if(!active())return;
        if(target.unlinked||!target.name){
            name.textContent='이 기록과 연결된 회원 계정을 확인할 수 없어요.';
            return;
        }
        name.textContent=target.name+'님';
        sync();
    }catch(error){
        if(active()){name.textContent='받는 회원을 확인하지 못했어요.';feedback.textContent=error.message;}
        return;
    }
    send.onclick=async()=>{
        if(!active()||send.disabled)return;
        blocked=true;sync();
        message.readOnly=true;
        feedback.textContent='알림함에 저장 중…';
        try{
            const result=await manualMemberNoticeRequest({action:'manualSend',scope,refId,nonce,at:target.at,ticket:target.ticket,message:message.value});
            if(!active())return;
            if(!result.saved)throw new Error('저장 여부를 확인하지 못했어요. 같은 창에서 다시 시도해 주세요.');
            const state=result.delivery||'unknown';
            const how=state==='inbox_no_device'?' 받는 회원의 휴대폰에서 알림 설정 → 이 기기 알림을 켜 주세요.':
                state==='inbox_member_off'?' 관리자 설정의 예약자에게 앱 알림을 확인해 주세요.':'';
            feedback.textContent='회원 알림함에 저장했어요. '+manualDeliveryLabel(state)+'.'+how;
            send.hidden=true;
        }catch(error){
            if(!active())return;
            feedback.textContent=error.message;
            blocked=[400,401,403,409].includes(error.http);
            // Keep the same body and idempotency token for a retry after an uncertain response.
            message.readOnly=blocked||!error.http||error.http>=500;
            sync();
        }
    };
}

let boardCommentContactSeq=0;
function clearBoardCommentContact(){
    ++boardCommentContactSeq;
    const panel=document.getElementById('boardCommentContact');
    if(!panel)return;
    panel.hidden=true;
    document.getElementById('boardCommentContactActions').hidden=true;
    document.getElementById('boardCommentContactStatus').textContent='';
    const retry=document.getElementById('boardCommentContactRetry');
    const notice=document.getElementById('boardCommentNotice');
    if(notice){notice.hidden=true;notice.onclick=null;}
    retry.hidden=true;
    retry.onclick=null;
    for(const id of ['boardCommentSms','boardCommentCall']){
        const link=document.getElementById(id);
        link.removeAttribute('href');
        link.onclick=null;
    }
}
async function showBoardCommentContact(postId){
    clearBoardCommentContact();
    if(!postId||!canUseBoardAuthorMenu())return;
    const viewer=auth.currentUser.uid, seq=boardCommentContactSeq;
    const panel=document.getElementById('boardCommentContact');
    if(!panel)return;
    const status=document.getElementById('boardCommentContactStatus');
    const retry=document.getElementById('boardCommentContactRetry');
    const active=()=>!panel.hidden&&seq===boardCommentContactSeq&&currPostId===postId&&
        canUseBoardAuthorMenu()&&auth.currentUser?.uid===viewer;
    panel.hidden=false;
    const notice=document.getElementById('boardCommentNotice');
    if(notice){notice.hidden=false;notice.onclick=()=>{if(active())void openManualMemberNotice('post',postId);};}
    const actions=document.getElementById('boardCommentContactActions');
    const sms=document.getElementById('boardCommentSms'),call=document.getElementById('boardCommentCall');
    sms.hidden=call.hidden=true;
    if(notice)actions.hidden=false;
    status.textContent='글 작성자의 등록 연락처 확인 중…';
    try{
        const result=await requestBoardAuthor('contact',postId);
        if(!active())return;
        if(result.unlinked){actions.hidden=true;status.textContent='작성자 계정이 확인되지 않은 글이에요.';return;}
        if(!/^0\d{8,10}$/.test(result.phone||'')){status.textContent='글 작성자의 등록 연락처가 없어요.';return;}
        for(const [id,scheme] of [['boardCommentSms','sms:'],['boardCommentCall','tel:']]){
            const link=document.getElementById(id);
            link.href=scheme+result.phone;
            link.hidden=false;
            link.onclick=event=>{if(!active())event.preventDefault();};
        }
        status.textContent='';
        document.getElementById('boardCommentContactActions').hidden=false;
    }catch(error){
        if(!active())return;
        status.textContent=error.message;
        retry.hidden=false;
        retry.onclick=()=>{if(active())void showBoardCommentContact(postId);};
    }
}

// ===== showPost =====
function showPost(id, d) {
    currPostId = id; currPost = d;
    document.getElementById('vTitle').innerText = d.title;
    setBoardAuthorTrigger(document.getElementById('vAuthor'),id,d.author||'작성자 미표시');
    document.getElementById('vContent').innerText = d.content;
    renderRefundAdminControls(id,d);
    const copy=document.getElementById('copyRefundAccount');
    const copyStatus=document.getElementById('copyRefundStatus');
    const account=isAdmin&&d.privateRefund&&d.canCopyRefund===true?readRefundAccount(d.content):'';
    const viewer=auth.currentUser?.uid;
    copy.hidden=!account;
    copyStatus.textContent='';
    copy.onclick=account?async()=>{
        if(!isAdmin||viewer!==auth.currentUser?.uid||currPostId!==id)return;
        try {
            await navigator.clipboard.writeText(account);
            copyStatus.textContent='환불계좌를 복사했어요. 이체 전에 예금주를 확인해 주세요.';
        } catch (_) {
            copyStatus.textContent='복사할 수 없어요. 본문에서 환불계좌를 길게 눌러 복사해 주세요.';
        }
    }:null;
    
    // ▼▼▼ [추가] 파일 다운로드 링크 처리 ▼▼▼
    const fileArea = document.getElementById('vFileArea');
    const fileLink = document.getElementById('vFileLink');
    const fileNameSpan = document.getElementById('vFileName');

    if (d.fileUrl) {
        // 파일이 있으면 보여줌
        fileArea.style.display = 'block';
        fileLink.href = d.fileUrl; // 다운로드 주소 연결
        fileNameSpan.innerText = d.fileName || "첨부파일 다운로드"; // 파일명 표시
    } else {
        // 없으면 숨김
        fileArea.style.display = 'none';
    }
    // ▲▲▲ 여기까지 추가됨 ▲▲▲
    
    document.getElementById('cmtName').value = currentUser ? currentUser.name : "";
    document.getElementById('cmtPw').value = "";
    document.getElementById('cmtTxt').value = "";
    
    loadComments();
    openModal('modalView');
    void showBoardCommentContact(id);
}

// ===== saveComment =====
async function saveComment() {
        const name = document.getElementById('cmtName').value.trim();
        const pw = document.getElementById('cmtPw').value.trim();
        const txt = document.getElementById('cmtTxt').value.trim();

        if(!name || !pw || !txt) return alert("이름, 비밀번호, 내용을 모두 입력하세요.");
        
        try {
            const hPw = await hashPassword(pw);
            await db.collection("posts").doc(currPostId).collection("comments").add({
                name: name, pwd: hPw, text: txt, at: new Date()
            });
            document.getElementById('cmtTxt').value = "";
            loadComments();
        } catch(e) {
            alert("댓글 등록 실패: " + e.message);
        }
    }

// ===== loadComments =====
function loadComments() {
    const list = document.getElementById('commentList');
    const postId = currPostId;
    const seq = window.__commentListSeq = (window.__commentListSeq || 0) + 1;
    renderListState(list,{kind:'loading',title:'댓글을 불러오고 있어요',detail:'잠시만 기다려 주세요.'});
    db.collection('posts').doc(postId).collection('comments').orderBy('at','asc').get().then(snap => {
        if (postId !== currPostId || seq !== window.__commentListSeq) return;
        list.replaceChildren();list.dataset.listState='ready';list.setAttribute('aria-busy','false');
        if (snap.empty) {
            renderListState(list,{kind:'empty',title:'아직 댓글이 없어요',detail:'첫 댓글을 남겨 보세요.',actionLabel:'댓글 쓰기',action:()=>document.getElementById('cmtTxt').focus()});return;
        }
        snap.forEach(doc => {
            const comment=doc.data(),row=document.createElement('div');row.className='cmt-item';
            const body=document.createElement('div'),name=document.createElement('div'),text=document.createElement('div');
            name.className='cmt-info';name.textContent=comment.name;
            text.className='cmt-txt';text.textContent=comment.text;
            body.append(name,text);
            const remove=document.createElement('button');remove.type='button';remove.className='cmt-del';remove.textContent='삭제';remove.onclick=()=>deleteComment(doc.id,comment.pwd);
            row.append(body,remove);list.append(row);
        });
    }).catch(error => {
        if (postId !== currPostId || seq !== window.__commentListSeq) return;
        console.error('댓글 로딩 실패:',error);
        renderListState(list,{kind:'error',title:'댓글을 불러오지 못했어요',detail:'잠시 후 다시 시도해 주세요.',actionLabel:'다시 불러오기',action:()=>loadComments()});
    });
}

// ===== deleteComment =====
async function deleteComment(cmtId, originPwd) {
    if(!confirm("선택한 댓글을 삭제하시겠습니까?")) return;

    // 1. 관리자는 비밀번호 없이 바로 삭제
    if(isAdmin) {
        db.collection("posts").doc(currPostId).collection("comments").doc(cmtId).delete()
        .then(() => {
            alert("관리자 권한으로 삭제되었습니다.");
            loadComments();
        })
        .catch(err => alert("삭제 실패: " + err.message));
        return;
    }

    // 2. 일반 사용자는 비밀번호 확인
    const pw = prompt("댓글 작성 시 입력한 비밀번호를 입력하세요");
    if(!pw) return;

    try {
        const hPw = await hashPassword(pw);
        if(hPw === originPwd) {
            await db.collection("posts").doc(currPostId).collection("comments").doc(cmtId).delete();
            alert("댓글이 삭제되었습니다.");
            loadComments();
        } else {
            alert("비밀번호가 일치하지 않습니다.");
        }
    } catch(e) {
        alert("오류: " + e.message);
    }
}

// ===== deletePost =====
async function deletePost() {
    if(!confirm("정말 이 글을 삭제하시겠습니까?")) return;

    if(currPost?.privateRefund){
        try {
            await bookingRefundPost('deleteRefundPost',{postId:currPostId});
            closeModal('modalView');
            loadPosts();
        } catch(e){alert('삭제 실패: '+e.message);}
        return;
    }

    // 1. 관리자면 비밀번호 없이 즉시 삭제
    if(isAdmin) {
         db.collection("posts").doc(currPostId).delete().then(() => { 
             alert("관리자 권한으로 삭제되었습니다."); 
             closeModal('modalView'); 
             loadPosts(); 
         }).catch(err => alert("삭제 실패: " + err.message));
         return;
    }
    
    // 2. 일반 유저는 비밀번호 확인
    const pw = prompt("글 작성 시 입력한 비밀번호를 입력하세요"); 
    if(!pw) return;

    try {
        const hPw = await hashPassword(pw);
        if (hPw === currPost.pwd) { 
            await db.collection("posts").doc(currPostId).delete();
            alert("삭제되었습니다."); 
            closeModal('modalView'); 
            loadPosts(); 
        } else {
            alert("비밀번호가 일치하지 않습니다.");
        }
    } catch(e) {
        alert("오류 발생: " + e.message);
    }
}

// ===== handleIndexError =====
function handleIndexError(err, list) {
    // 에러 메시지에서 링크 주소 추출
    const match = err.message.match(/https:\/\/[^\s]+/);

    if((err.message.includes("index") || err.message.includes("indexes")) && match) {
        const url = match[0]; // 링크 주소
        
        list.innerHTML = `
            <div style="background:#fff1f2; color:#e11d48; padding:15px; border-radius:8px; border:1px solid #fca5a5; font-size:0.9rem; text-align:center;">
                <p style="font-weight:bold; margin-bottom:10px; font-size:1rem;">⚠️ 데이터베이스 설정 필요</p>
                <p style="margin-bottom:15px; color:#374151; line-height:1.4;">
                    새로운 검색 기능(이름 조회)을 사용하려면<br>
                    파이어베이스에 <b>'색인(Index)'</b>을 추가해야 합니다.<br>
                    아래 버튼을 누르면 자동으로 설정 화면으로 이동합니다.
                </p>
                <a href="${url}" target="_blank" style="display:inline-block; background:#2563eb; color:white; text-decoration:none; padding:12px 20px; border-radius:8px; font-weight:bold; box-shadow:0 2px 4px rgba(0,0,0,0.1);">
                    👉 설정 자동 추가하기 (클릭)
                </a>
                <p style="font-size:0.8rem; color:#64748b; margin-top:15px;">
                    * 버튼 클릭 후 <b>[색인 만들기]</b>를 꼭 눌러주세요.<br>
                    * 적용까지 <b>1~3분 정도 소요</b>됩니다. 잠시 후 다시 검색해보세요.
                </p>
            </div>
        `;
    } else {
        list.innerHTML = `<div style="padding:15px; color:red; text-align:center;">오류가 발생했습니다:<br>${err.message}</div>`;
    }
}

function formatRefundAccountFields(bank, number, holder) {
    const tidy=value=>String(value||'').trim().replace(/\s+/g,' ');
    const name=tidy(bank), acct=tidy(number), owner=tidy(holder);
    if(!name)return {field:'rfBankName',message:'은행을 입력해 주세요.'};
    const digits=acct.replace(/[ -]/g,'');
    if(!/^[0-9]{6,24}$/.test(digits))return {field:'rfAccountNumber',message:'계좌번호를 확인해 주세요. 숫자만 입력해도 돼요.'};
    if(!owner)return {field:'rfAccountHolder',message:'예금주를 입력해 주세요.'};
    return {text:[name,digits,owner].join(' '),fields:{bank:name,number:digits,holder:owner}};
}
function resetRefundFormFeedback(){
    const form=document.getElementById('refundAccountForm');
    document.getElementById('refundFieldError').textContent='';
    form.querySelectorAll('[aria-invalid]').forEach(input=>input.removeAttribute('aria-invalid'));
}

// Prefill stays in this open form and never in browser storage.
async function prefillRefundAccount() {
    const uid=auth.currentUser?.uid;
    const form=document.getElementById('refundAccountForm');
    const note=document.getElementById('refundAccountPrefillStatus');
    if(note)note.textContent='';
    if(!uid||!form||currentUser?.uid!==uid)return;
    watchRefundAccountSession(uid);
    const keys={bank:'rfBankName',number:'rfAccountNumber',holder:'rfAccountHolder'};
    const fields=Object.fromEntries(Object.entries(keys).map(([k,id])=>[k,document.getElementById(id)]));
    const initial={};
    fields.holder.value=String(currentUser?.name||'').trim().slice(0,40);
    for(const [k,field] of Object.entries(fields))initial[k]=field.value;
    const seq=++refundFormSequence;
    const touched=new Set();
    const cleanup=()=>{
        form.removeEventListener('input',mark);
        form.removeEventListener('reset',reset);
    };
    const mark=e=>touched.add(e.target?.id);
    const reset=()=>{if(seq===refundFormSequence)refundFormSequence++;cleanup();};
    form.addEventListener('input',mark);
    form.addEventListener('reset',reset);
    try{
        const res=await bookingRefundPost('lastRefundAccount',{});
        if(seq!==refundFormSequence||auth.currentUser?.uid!==uid||currentUser?.uid!==uid||
            document.getElementById('modalRefund')?.style.display!=='flex')return;
        if(!res?.account)return;
        const {bank,number,holder}=res.account;
        const account=formatRefundAccountFields(bank,number,holder);
        if(account.field)return;
        // A bank and its account number must remain paired. Never mix an old
        // account with one the member started typing while the fetch was pending.
        if(touched.size||Object.entries(fields).some(([k,field])=>field.value!==initial[k]))return;
        for(const [k,field] of Object.entries(fields))field.value=account.fields[k];
        if(note)note.textContent='이전 환불계좌를 불러왔어요. 맞는지 확인하고 필요하면 수정해 주세요.';
    }catch(_){/* First-time or offline: the member can still type the account. */}
    finally{cleanup();}
}

// ===== moveToCancelBoard =====
function moveToCancelBoard() {
    resetRefundFormFeedback();
    const read=id=>document.getElementById(id).value;
    const account=formatRefundAccountFields(read('rfBankName'),read('rfAccountNumber'),read('rfAccountHolder'));
    if(account.field){
        document.getElementById('refundFieldError').textContent=account.message;
        const field=document.getElementById(account.field);
        field.setAttribute('aria-invalid','true');
        field.focus();
        return;
    }
    const accountInfo=account.text;

    // 2. 환불 불가 내역 경고 확인 (전역변수 tempCancelTargets 사용)
    const hasNoRefund = tempCancelTargets.some(t => t.refundRate === 0);
    if (hasNoRefund) {
        if(!confirm("규정상 [환불 불가] 내역이 포함되어 있습니다.\n그래도 취소 요청하시겠습니까?")) return;
    }

    // 3. 게시글 내용 구성
    const userName = currentUser ? currentUser.name : "회원";
    const totalAmt = tempCancelTargets.reduce((sum, t) => sum + t.refundAmt, 0);
    
    // 취소 대상 내역 텍스트 생성
    let detailsTxt = "";
    tempCancelTargets.forEach(t => {
        detailsTxt += `- ${t.center&&t.center!=='국제'?t.center+' ':''}${t.date} ${t.court ? t.court + '코트 ' : ''}${t.time}:00 (환불예정: ${t.refundAmt.toLocaleString()}원)\n`;
    });

    const content = `[예약 취소 요청]
신청자: ${userName}
연락처: ${currentUser ? currentUser.phone : '-'}

[취소 대상]
${detailsTxt}
------------------
총 환불 예정 금액: ${totalAmt.toLocaleString()}원
환불 계좌: ${accountInfo}

위 예약의 취소를 요청합니다.`;

    // 4. 모달 전환 (환불 모달 닫기 -> 글쓰기 모달 열기)
    closeModal('modalRefund');
    openWrite(); // 글쓰기 창 열기 (초기화됨)
    privateRefundSmsDraft={
        uid:currentUser?.uid,center:tempCancelTargets[0]?.center||currentCenter,
        slots:tempCancelTargets.map(t=>({date:String(t.date||''),court:Number(t.court),time:Number(t.time)})),
        account,
    };

    // 5. 글쓰기 폼에 데이터 자동 입력
    // 카테고리 설정
    const catSelect = document.getElementById('pstCat');
    if(catSelect){catSelect.value="취소/환불";catSelect.disabled=true;}
    toggleFileBox();
    
    // 제목 및 내용 설정
    document.getElementById('pstTitle').value = `[취소요청] ${userName} 예약 취소합니다.`;
    document.getElementById('pstContent').value = content;
    
    // 로그인 기반 비밀글: 별도의 비밀번호가 필요하지 않습니다.
    document.getElementById('pstPwd').placeholder = "취소/환불 요청은 로그인으로 보호됩니다.";

    alert("내용을 확인하고 [등록]을 눌러주세요. 작성자와 관리자만 본문을 볼 수 있어요.");
}

// ===== checkSecretAndShow =====
async function checkSecretAndShow(id, post, isSecret) {
    if(post.privateRefund){
        try {await showPrivateRefundPost(id);}
        catch(e){alert(e.message);}
        return;
    }
    // 1. 공지사항이거나 관리자면 바로 통과
    if (!isSecret || isAdmin) {
        showPost(id, post);
        return;
    }

    // 2. 일반 글: 비밀번호 입력 받기
    const inputPw = prompt("🔒 비밀글입니다.\n작성 시 입력한 비밀번호를 입력하세요.");
    
    if (inputPw) {
        try {
            // 입력한 비번을 암호화해서 DB의 암호와 비교
            const hPw = await hashPassword(inputPw);
            
            if (hPw === post.pwd) {
                showPost(id, post); // 일치하면 내용 보여줌
            } else {
                alert("비밀번호가 일치하지 않습니다.");
            }
        } catch (e) {
            alert("오류가 발생했습니다.");
        }
    }
}

// ===== toggleFileBox =====
function toggleFileBox() {
    const cat = document.getElementById('pstCat').value;
    const pwd = document.getElementById('pstPwd');
    if(pwd?.parentElement)pwd.parentElement.hidden=cat==='취소/환불';
    const fileRow = document.getElementById('fileUploadRow');
    
    // '단체대관'일 때만 보이고, 나머지는 숨김
    if(cat === '단체대관') {
        fileRow.style.display = 'block';
    } else {
        fileRow.style.display = 'none';
        // 숨겨질 때 선택된 파일도 초기화 (실수로 업로드 방지)
        document.getElementById('pstFile').value = ""; 
    }
}
