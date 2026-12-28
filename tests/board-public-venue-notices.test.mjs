import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
const code=readFileSync(new URL('../js/board.js',import.meta.url),'utf8');
const helper=code.slice(code.indexOf('const VENUE_GUIDE_NOTICE='),code.indexOf('function refreshOpenVenueInformationNotice('));
const ids=['국제','능동','동부','원도심'];
const accounts=Object.fromEntries(ids.map((id,i)=>[id,{bankName:'농협 (합성)',bankAccount:'000-0000-000'+i}]));
let open=new Set(['국제']);
const ctx={CENTERS:Object.fromEntries(ids.map(id=>[id,{}])),isPublicCenter:id=>open.has(id),getVenuePolicy:id=>accounts[id],validVenueBankAccount:a=>!!a?.bankAccount};
const f=vm.runInNewContext(helper+'\nboardVenueNoticeView',ctx);
const guide='Zct0MyHMi2N5eH48YJqd',bank='mhqF05vZMBxIu9AQNGga';
const raw={title:'[필독]이용안내',content:'김해시 테니스장 이용안내(국제, 능동, 동부, 원도심)\n\n○ 운영시간\n06~22시\n농협\n000-0000-0000 국제\n000-0000-0001 능동\n000-0000-0002 동부\n000-0000-0003 원도심\n예금주: 합성\n단체대관 : 그대로\n\n○ 취소 및 환불\n원문 보존'};
function check(view,wanted){for(const id of ids){assert.equal(view.content.includes(id),wanted.includes(id),id);assert.equal(view.content.includes(accounts[id].bankAccount),wanted.includes(id),id+' account');}}
test('closed or unconfigured venues absent from both notices for public members',()=>{open=new Set(['국제']);for(const id of [guide,bank])check(f(id,raw),['국제']);assert.match(f(guide,raw).content,/단체대관 : 그대로\n\n○ 취소 및 환불\n원문 보존/);});
test('administrator sees all four without opening any',()=>{open=new Set(['국제']);for(const id of [guide,bank])check(f(id,raw,true),ids);});
test('publication changes apply individually and immediately, and close again',()=>{open=new Set(['국제','동부']);for(const id of [guide,bank])check(f(id,raw),['국제','동부']);open=new Set(ids);for(const id of [guide,bank])check(f(id,raw),ids);open=new Set(['국제']);for(const id of [guide,bank])check(f(id,raw),['국제']);});
test('public storage template never includes extra accounts even when all open; unrelated posts unchanged',()=>{open=new Set(ids);for(const id of [guide,bank]){const safe=f(id,raw,true,true);check(safe,['국제']);check(f(id,safe),ids);}assert.equal(f('other',raw),raw);});
test('account lookup failure never falls back to a different venue account',()=>{open=new Set(['국제','능동']);const before=accounts['능동'];delete accounts['능동'];const view=f(bank,raw);assert.match(view.content,/능동 : 입금계좌 확인 중/);assert(!view.content.includes(before.bankAccount));accounts['능동']=before;});
