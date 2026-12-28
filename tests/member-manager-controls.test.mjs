import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const manager=read('js/member-manager.js'),settings=read('js/admin-settings.js');
const upload=uid=>'https://firebasestorage.googleapis.com/v0/b/tenniskj.firebasestorage.app/o/'+encodeURIComponent('proofs/'+uid+'_proof_1893016500000.jpg')+'?alt=media&token=synth';
function fixture(){
    function node(){
        return {style:{},children:[],attrs:{},value:'',hidden:false,disabled:false,textContent:'',
            setAttribute(name,value){this.attrs[name]=value;},removeAttribute(name){delete this[name];},
            append(...children){this.children.push(...children);},replaceChildren(...children){this.children=children;},
            scrollIntoView(){}};
    }
    const es=new Map();
    const get=id=>{if(!es.has(id))es.set(id,node());return es.get(id);};
    const rows=new Map([
        ['admin',{isAdmin:true,name:'가상 관리자'}],
        ['target',{isCitizen:false,verifStatus:'PENDING',name:'가상 회원',phone:'000',email:'contact@example.test',address:'가상 주소',proofUrl:upload('target')}],
        ['other',{isCitizen:true,verifStatus:'APPROVED',name:'다른 회원'}],
        ['manual',{isCitizen:false,verifStatus:'NONE',name:'미인증 회원'}],
        ['rejected',{isCitizen:false,verifStatus:'REJECTED',name:'반려된 회원'}],
        ["punctuated'(\"<>",{name:'<script>이름</script>'}]
    ]);
    const events=[];let signInCallback, allow=true, changeOnConfirm, afterTransactionRead, denyAudit=false;
    const snapshot=id=>({id,exists:rows.has(id),data:()=>rows.has(id)?{...rows.get(id)}:undefined});
    const c={document:{getElementById:get,createElement:node},URL,isAdmin:true,console,currentUser:{isAdmin:true},canManageSharedMembers:()=>true,
        firebase:{firestore:{FieldValue:{serverTimestamp:()=>1,delete:()=>null}}},
        db:{collection:name=>{if(name==='citizen_audit')return {doc:()=>({id:'new-audit'})};assert.equal(name,'users');return {doc:id=>({id,get:async()=>snapshot(id)}),get:async()=>({docs:[...rows.keys()].map(snapshot)})};},
            runTransaction:async action=>{
                const writes=[],audits=[];
                const result=await action({get:async ref=>{afterTransactionRead?.(ref.id);return snapshot(ref.id);},
                    update:(ref,patch)=>writes.push([ref.id,patch]),
                    set:(ref,data)=>audits.push([ref.id,data])});
                if(denyAudit&&audits.length)throw Error('audit creation denied');
                for(const [id,patch] of writes){events.push(['update',id,patch]);Object.assign(rows.get(id),patch);}
                for(const [id,data] of audits)events.push(['manual-audit',id,data]);
                return result;
            }},
        auth:{currentUser:{uid:'admin'},onAuthStateChanged:fn=>{signInCallback=fn;return ()=>{signInCallback=null;};},
            sendPasswordResetEmail:async addr=>events.push(['mail',addr])},
        bookingRefundPost:async(action,payload)=>{events.push(['lookup',action,payload.targetUid]);return {email:'login@example.test',maskedEmail:'l***@example.test'};},
        alert:s=>events.push(['alert',s]),confirm:message=>{events.push(['confirm',message]);changeOnConfirm?.();return allow;},
        deleteProofByUrl:async url=>{events.push(['cleanup',url]);return true;},appendCitizenAudit:async(id,action)=>events.push(['audit',id,action])
    };
    c.window=c;vm.createContext(c);vm.runInContext(settings,c);c.loadCitizenProofBlob=async()=> "blob:synthetic";c.URL=class extends URL { static revokeObjectURL(url){events.push(["revoke-blob",url]);} };vm.runInContext(manager,c);
    const signIn=uid=>{c.auth.currentUser=uid?{uid}:null;signInCallback?.(c.auth.currentUser);};
    const confirmation=(yes,after)=>{allow=yes;changeOnConfirm=after;};
    return {c,get,rows,events,signIn,confirmation,onRead:fn=>{afterTransactionRead=fn;},denyAudit:()=>{denyAudit=true;}};
}
test('admin reset checks actual login email, uses masked confirmation, and never sends to editable profile email',async()=>{
    const x=fixture();await x.c.openMemberManager();
    x.c.selectMemberManager('target');
    x.confirmation(false);await x.c.resetMemberManagerPassword();
    assert.equal(x.events.filter(e=>e[0]==='mail').length,0);
    x.confirmation(true);await x.c.resetMemberManagerPassword();
    assert.deepEqual(x.events.filter(e=>e[0]==='mail'),[['mail','login@example.test']]);
    const confirms=x.events.filter(e=>e[0]==='confirm');
    assert.ok(confirms.every(([,text])=>text.includes('l***@example.test')&&!text.includes('contact@example.test')));
});
test('manager clears selected profile and prevents sending on account change during verification',async()=>{
    const x=fixture();await x.c.openMemberManager();x.c.selectMemberManager('target');
    x.confirmation(true,()=>x.signIn('other'));
    await x.c.resetMemberManagerPassword();
    assert.equal(x.events.filter(e=>e[0]==='mail').length,0);
    assert.equal(x.get('modalMemberManager').style.display,'none');
    assert.equal(x.get('memberEditEmail').value,'');
});
test('profile rows are text-only and preserve the real Firestore document ID on click',async()=>{
    const x=fixture();await x.c.openMemberManager();
    const row=x.get('memberManagerList').children.find(b=>b.children[0].textContent==='<script>이름</script>');
    assert.ok(row);row.onclick();
    assert.equal(x.get('memberEditHeading').textContent,'<script>이름</script> · 회원 정보');
    x.get('memberEditEmail').value='updated@example.test';
    await x.c.saveMemberManagerEdit();
    assert.equal(x.rows.get("punctuated'(\"<>").email,'updated@example.test');
});
test('citizen approve requires checked rendered proof, then commits only selected target and cleans up afterward',async()=>{
    const x=fixture();await x.c.openMemberManager();x.c.selectMemberManager('target');
    await x.c.changeMemberCitizenStatus('APPROVED');
    assert.equal(x.rows.get('target').verifStatus,'PENDING');
    await x.c.reviewMemberCitizenProof();x.get('memberCitizenImage').onload();
    assert.equal(x.get('memberCitizenApproveBtn').disabled,true);
    x.get('memberCitizenReviewed').checked=true;x.c.syncMemberCitizenButtons();
    assert.equal(x.get('memberCitizenApproveBtn').disabled,false);
    await x.c.changeMemberCitizenStatus('APPROVED');
    assert.equal(x.rows.get('target').isCitizen,true);
    assert.equal(x.rows.get('target').proofUrl,'');
    assert.deepEqual(x.events.filter(e=>['update','cleanup','audit'].includes(e[0])).map(e=>e[0]),['update','cleanup','audit']);
    assert.equal(x.get('memberCitizenRevokeBtn').hidden,false);
    assert.equal(x.get('memberCitizenReview').hidden,true);
});
test('initial local admin without server isAdmin and changed evidence cannot alter status',async()=>{
    const denied=fixture();denied.rows.get('admin').isAdmin=false;
    await denied.c.openMemberManager();denied.c.selectMemberManager('target');
    await denied.c.changeMemberCitizenStatus('REJECTED');
    assert.equal(denied.events.some(e=>e[0]==='update'),false);
    const x=fixture();await x.c.openMemberManager();x.c.selectMemberManager('target');
    await x.c.reviewMemberCitizenProof();x.get('memberCitizenImage').onload();
    x.get('memberCitizenReviewed').checked=true;x.c.syncMemberCitizenButtons();
    x.onRead(id=>{if(id==='target')x.rows.get(id).proofUrl=upload('target').replace('1893016500000','1893016600000');});
    await x.c.changeMemberCitizenStatus('APPROVED');
    assert.equal(x.rows.get('target').verifStatus,'PENDING');
    assert.equal(x.events.some(e=>['update','cleanup','audit'].includes(e[0])),false);
});
test('revocation checks existing approval and resets status without changing other profiles',async()=>{
    const x=fixture();await x.c.openMemberManager();x.c.selectMemberManager('other');
    await x.c.changeMemberCitizenStatus('REVOKED');
    assert.equal(x.rows.get('other').isCitizen,false);
    assert.equal(x.rows.get('other').verifStatus,'NONE');
    assert.equal(x.rows.get('target').verifStatus,'PENDING');
});


test('manual certification is discoverable only for unverified or rejected members; requires attestation and named confirmation',async()=>{
    for(const id of ['manual','rejected']){
        const x=fixture();await x.c.openMemberManager();
        x.c.selectMemberManager('target');
        assert.equal(x.get('memberCitizenManualBtn').hidden,true);
        x.c.selectMemberManager('other');
        assert.equal(x.get('memberCitizenManualBtn').hidden,true);
        x.c.selectMemberManager(id);
        assert.equal(x.get('memberCitizenManualBtn').hidden,false);
        x.c.openMemberCitizenManualReview();
        assert.equal(x.get('memberCitizenManualReview').hidden,false);
        assert.equal(x.get('memberCitizenManualSubmit').disabled,true);
        await x.c.manuallyVerifyMemberCitizen();
        assert.equal(x.events.some(e=>e[0]==='update'),false);
        x.get('memberCitizenManualAttested').checked=true;x.c.syncMemberCitizenButtons();
        assert.equal(x.get('memberCitizenManualSubmit').disabled,false);
        x.confirmation(false);await x.c.manuallyVerifyMemberCitizen();
        assert.equal(x.events.some(e=>e[0]==='update'),false);
        x.confirmation(true);await x.c.manuallyVerifyMemberCitizen();
        assert.ok(x.events.filter(e=>e[0]==='confirm').every(([,msg])=>msg.includes(x.rows.get(id).name)));
        assert.equal(x.rows.get(id).isCitizen,true);
        assert.equal(x.rows.get(id).verifStatus,'APPROVED');
        assert.equal(x.get('memberCitizenManualReview').hidden,true);
        assert.equal(x.get('memberCitizenRevokeBtn').hidden,false);
        const event=x.events.find(e=>e[0]==='manual-audit');
        assert.deepEqual({...event[2]},{uid:id,action:'MANUAL_APPROVED',at:1,actorUid:'admin',source:'member_manager_offline_proof'});
        assert.equal(x.events.some(e=>e[0]==='cleanup'),false);
    }
});

test('manual approval cannot overwrite a new application or commit if audit creation fails',async()=>{
    for(const blocker of ['new application','audit denied','changed name','admin revoked']){
        const x=fixture();await x.c.openMemberManager();x.c.selectMemberManager('manual');x.c.openMemberCitizenManualReview();
        x.get('memberCitizenManualAttested').checked=true;
        if(blocker==='new application')x.onRead(id=>{if(id==='manual')Object.assign(x.rows.get(id),{verifStatus:'PENDING',proofUrl:upload(id)});});
        if(blocker==='changed name')x.onRead(id=>{if(id==='manual')x.rows.get(id).name='새 회원명';});
        if(blocker==='admin revoked')x.onRead(id=>{if(id==='admin')x.rows.get(id).isAdmin=false;});
        if(blocker==='audit denied')x.denyAudit();
        await x.c.manuallyVerifyMemberCitizen();
        assert.equal(x.rows.get('manual').isCitizen,false,blocker);
        assert.equal(x.events.some(e=>['update','manual-audit','cleanup'].includes(e[0])),false,blocker);
    }
});

test('changing the selected member clears the manual verification attestation',async()=>{
    const x=fixture();await x.c.openMemberManager();x.c.selectMemberManager('manual');x.c.openMemberCitizenManualReview();
    x.get('memberCitizenManualAttested').checked=true;
    x.c.selectMemberManager('rejected');
    assert.equal(x.get('memberCitizenManualReview').hidden,true);
    assert.equal(x.get('memberCitizenManualAttested').checked,false);
    await x.c.manuallyVerifyMemberCitizen();
    assert.equal(x.rows.get('rejected').isCitizen,false);
});

test('legacy static proof is reviewable and logout revokes the preview immediately',async()=>{
    const x=fixture();x.rows.get('target').proofUrl=upload('target').replace('_proof_1893016500000.jpg','_proof.jpg');
    await x.c.openMemberManager();x.c.selectMemberManager('target');
    await x.c.reviewMemberCitizenProof();x.get('memberCitizenImage').onload();
    assert.equal(x.get('memberCitizenImage').src,'blob:synthetic');
    x.signIn(null);
    assert.ok(x.events.some(e=>e[0]==='revoke-blob'&&e[1]==='blob:synthetic'));
    assert.equal(x.get('memberCitizenImage').src,undefined);
    assert.equal(x.get('modalMemberManager').style.display,'none');
});
