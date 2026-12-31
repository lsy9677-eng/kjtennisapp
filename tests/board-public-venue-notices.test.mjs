import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const code=readFileSync(new URL('../js/board.js',import.meta.url),'utf8');
const helper=code.slice(code.indexOf('const VENUE_GUIDE_NOTICE='),code.indexOf('function refreshOpenVenueInformationNotice('));
const ids=['국제','능동','동부','원도심'];
const accounts=Object.fromEntries(ids.map((id,i)=>[id,{bankName:'농협 (합성)',bankAccount:'000-0000-000'+i}]));
let open=new Set(['국제']);
const ctx={isAdmin:false,CENTERS:Object.fromEntries(ids.map(id=>[id,{}])),isPublicCenter:id=>open.has(id),getVenuePolicy:id=>accounts[id],validVenueBankAccount:a=>!!a?.bankAccount};
const f=vm.runInNewContext(helper+'\nboardVenueNoticeView',ctx);
const guide='Zct0MyHMi2N5eH48YJqd',bank='mhqF05vZMBxIu9AQNGga';
const raw={title:'[필독]이용안내',content:'김해시 테니스장 이용안내(국제, 능동, 동부, 원도심)\n\n○ 운영시간\n06~22시\n농협\n000-0000-0000 국제\n000-0000-0001 능동\n000-0000-0002 동부\n000-0000-0003 원도심\n예금주: 합성\n단체대관 : 그대로\n\n○ 취소 및 환불\n원문 보존'};
function check(view,wanted){for(const id of ids){assert.equal(view.content.includes(id),wanted.includes(id),id);assert.equal(view.content.includes(accounts[id].bankAccount),wanted.includes(id),id+' account');}}
test('closed or unconfigured venues absent from both notices for public members',()=>{open=new Set(['국제']);for(const id of [guide,bank])check(f(id,raw),['국제']);assert.match(f(guide,raw).content,/단체대관 : 그대로\n\n○ 취소 및 환불\n원문 보존/);});
test('administrator and ordinary visitor see only published venues',()=>{open=new Set(['국제']);for(const role of [true,false]){ctx.isAdmin=role;for(const id of [guide,bank])check(f(id,raw),['국제']);}assert.match(code,/boardVenueNoticeView\(doc\.id,raw\)/);assert.match(code,/boardVenueNoticeView\(id,d\)/);});
test('publication changes apply individually and immediately, and close again',()=>{open=new Set(['국제','동부']);for(const id of [guide,bank])check(f(id,raw),['국제','동부']);open=new Set(ids);for(const id of [guide,bank])check(f(id,raw),ids);open=new Set(['국제']);for(const id of [guide,bank])check(f(id,raw),['국제']);});
test('public storage template never includes extra accounts even when all open; unrelated posts unchanged',()=>{open=new Set(ids);for(const id of [guide,bank]){const safe=f(id,raw,true);check(safe,['국제']);check(f(id,safe),ids);}assert.equal(f('other',raw),raw);});
test('account lookup failure never falls back to a different venue account',()=>{open=new Set(['국제','능동']);const before=accounts['능동'];delete accounts['능동'];const view=f(bank,raw);assert.match(view.content,/능동 : 입금계좌 확인 중/);assert(!view.content.includes(before.bankAccount));accounts['능동']=before;});

test('custom notice titles and explanatory text survive reads and save preparation',()=>{
    open=new Set(['국제']);const draft={title:'2027년 공지 - 체육회',content:'입금 전 반드시 확인하세요.\n○ 입금계좌\n국제 : 경남은행 (합성) 000-0000-0000\n능동 : 농협 000-0000-0001\n기존 입금은 관리자 문의\n국제 : 오전 6시 이용 가능'};
    const safe=f(bank,draft,true),view=f(bank,safe);
    assert.equal(view.title,draft.title);assert.match(view.content,/입금 전 반드시 확인하세요/);assert.match(view.content,/기존 입금은 관리자 문의/);assert.match(view.content,/국제 : 오전 6시 이용 가능/);assert.doesNotMatch(safe.content,/능동|000-0000-0001/);assert.equal(view.content,safe.content);
    open=new Set(ids);const all=f(bank,safe);for(const id of ids)assert.match(all.content,new RegExp(accounts[id].bankAccount));assert.equal(all.title,draft.title);
});
test('a newly published venue whose old account was cleared shows no payment destination',()=>{
    open=new Set(['국제','능동']);const old=accounts['능동'];accounts['능동']={bankName:'',bankAccount:''};try{const view=f(bank,raw);assert.match(view.content,/능동 : 입금계좌 확인 중/);assert.doesNotMatch(view.content,/000-0000-0001/);assert.equal(view.content.match(/000-0000-0000/g).length,1);}finally{accounts['능동']=old;}
});
test('the editable account placeholder is stable and retains unrelated guide formatting',()=>{
    open=new Set(['국제']);const template=vm.runInNewContext(helper+'\nboardVenueNoticeTemplate',{...ctx});
    const draft=template(raw.content);
    assert.match(draft,/○ 입금계좌\n단체대관 : 그대로/);assert.doesNotMatch(draft,/000-0000-|예금주:/);assert.equal(template(draft),draft);
    assert.match(f(guide,{title:'새 제목',content:draft}).content,/김해시 테니스장 이용안내\(국제\)\n\n○ 운영시간/);
});
function editorFixture(id,post){
    const field=(value='')=>({value,style:{},files:[],checked:false,hidden:true});
    const ids=['pstCat','pstTitle','pstAuthor','pstContent','pstPwd','chkNotice','pstNoticeOrder','pstFile','noticeOption','venueNoticeEditHelp'];
    const elements=Object.fromEntries(ids.map(id=>[id,field()]));
    const events=[],btn={innerText:'등록',disabled:false},head={innerText:''};
    const context=vm.createContext({document:{getElementById:id=>elements[id],querySelector:s=>s.includes('modal-head')?head:btn},
      auth:{currentUser:{uid:'admin'}},currentUser:{uid:'admin',name:'관리자'},isAdmin:true,CENTERS:ctx.CENTERS,isPublicCenter:ctx.isPublicCenter,getVenuePolicy:ctx.getVenuePolicy,validVenueBankAccount:ctx.validVenueBankAccount,
      currPostId:id,currPost:post,editTargetId:null,db:{collection:name=>({doc:key=>({update:async data=>events.push({name,key,data:JSON.parse(JSON.stringify(data))})})})},
      closeModal:id=>events.push({closed:id}),openModal:id=>events.push({opened:id}),alert:message=>events.push({message}),window:{},console});
    vm.runInContext(code,context);context.toggleFileBox=()=>{};context.loadPosts=()=>events.push({reloaded:true});
    return {context,elements,events,btn};
}
test('administrator can edit and save the actual account notice title and text without reassigning original owner',async()=>{
    open=new Set(ids);const post={...raw,title:'이전 공지',category:'공지',author:'기존 작성자',uid:'original-owner',isNotice:true,noticeOrder:2,content:'국제 : 농협 000-0000-0000\n능동 : 농협 000-0000-0001'};
    const {context,elements,events}=editorFixture(bank,post);await context.tryEditPost();
    assert.equal(elements.pstTitle.value,post.title);assert.equal(elements.venueNoticeEditHelp.hidden,false);assert.equal(elements.pstContent.value,'○ 입금계좌');
    elements.pstTitle.value='새 공지 제목';elements.pstContent.value='새 본문 메모\n○ 입금계좌';
    await context.savePost();const written=events.find(e=>e.name==='posts');
    assert.equal(written.key,bank);assert.equal(written.data.title,'새 공지 제목');assert.match(written.data.content,/새 본문 메모/);check(written.data,['국제']);assert(!Object.hasOwn(written.data,'uid'));assert(!Object.hasOwn(written.data,'pwd'));assert.equal(written.data.author,'기존 작성자');assert.equal(written.data.noticeOrder,2);assert(events.some(e=>e.reloaded));
});
test('ordinary notice edit retains a custom title and body and does not transfer ownership',async()=>{
    const post={title:'기존 공지',content:'기존 본문',category:'공지',author:'작성자',isNotice:true,noticeOrder:4,uid:'original-owner'};
    const {context,elements,events}=editorFixture('ordinary-notice',post);await context.tryEditPost();
    assert.equal(elements.venueNoticeEditHelp.hidden,true);elements.pstTitle.value='수정 제목';elements.pstContent.value='수정 본문';await context.savePost();const saved=events.find(e=>e.name==='posts').data;assert.equal(saved.title,'수정 제목');assert.equal(saved.content,'수정 본문');assert(!Object.hasOwn(saved,'uid'));assert.equal(saved.isNotice,true);assert.equal(saved.noticeOrder,4);
});
test('failed notice update does not close the edit form or display a success alert',async()=>{
    const post={title:'공지',content:'본문',category:'공지',author:'작성자',isNotice:true,noticeOrder:1};const {context,events,btn}=editorFixture('ordinary-notice',post);await context.tryEditPost();events.length=0;context.db.collection=()=>({doc:()=>({update:async()=>{throw Error('permission-denied')}})});context.console={error(){}};await context.savePost();assert(events.some(e=>e.message?.includes('permission-denied')));assert(!events.some(e=>e.closed||e.reloaded));assert.equal(btn.disabled,false);
});

test('legacy account variants cannot leak closed accounts, but contact numbers and dates survive',()=>{
    open=new Set(['국제']);const harmless=['010-0000-0000','2027-01-01','국제 : 문의 010-0000-0000','국제: 농협 앞 주차장 이용','문의: 055-123-4567','070-0000-0000','080-000-0000','+82-10-0000-0000','20270101-20271231'];
    const stale=['능동 000-0000-0001','000-0000-0001 (능동)','- 능동 : 농협 000-0000-0001','능동 계좌: 000-0000-0001','경남은행 000-0000-0001','농협 352 0000 0000 11 (문의 010-0000-0000)','계좌 352 0000 0000 11 (2027-01-01 변경)','능동 : 352 0000 0000 11','카카오뱅크 3333 00 0000000'];
    const view=f(bank,{title:'안내',content:[...harmless,'○ 입금계좌',...stale,'마지막 문장'].join('\n')});
    for(const line of harmless)assert(view.content.includes(line),line);
    for(const line of stale)assert(!view.content.includes(line),line);
    assert.match(view.content,/○ 입금계좌\n국제 :/);assert.match(view.content,/마지막 문장/);
});
test('editor gives a clear error for manually typed account and does not save or lose the draft',async()=>{
    open=new Set(['국제']);const draft={title:'공지',content:'○ 입금계좌',category:'공지',author:'관리자',isNotice:true,noticeOrder:1};
    const {context,elements,events}=editorFixture(bank,draft);await context.tryEditPost();elements.pstContent.value='안내\n능동 계좌: 000-0000-0001';await context.savePost();assert(events.some(e=>e.message?.includes('구장별 입금계좌 설정')));assert(!events.some(e=>e.name==='posts'));assert(elements.pstContent.value.includes('000-0000-0001'));
});
