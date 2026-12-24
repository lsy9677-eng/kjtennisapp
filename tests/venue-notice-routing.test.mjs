import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {VENUE_COURTS,bankForVenue,bankForReceivedNotice,managedVenueIds,planNotices,planGroupedCancellation} from '../push-server/core.mjs';
const source=name=>fs.readFileSync(new URL('../'+name,import.meta.url),'utf8');
const ids=Object.keys(VENUE_COURTS);
const config={bankName:'공통 은행',bankAccount:'111-111-111',venueBankAccounts:Object.fromEntries(ids.map((id,i)=>[id,{bankName:'테스트은행',bankAccount:String(i+1).repeat(3)+'-111-111'}]))};
test('all four received notices and old history use the correct separate account; invalid never falls back',()=>{
  for(const id of ids){
    const bank=bankForVenue(config,id);assert.deepEqual(bank,config.venueBankAccounts[id]);
    const entries=planNotices({uid:'member',requestId:'fixture',center:id,at:1500,date:'2030-01-01',slotText:'1코트 10시'},{member:true,admin:true},['scoped-admin'],bank,null);
    assert.match(entries[0].bank,new RegExp(bank.bankAccount+'$'));
    assert.equal(entries[1].bank,'');
    assert.equal(bankForReceivedNotice({role:'member',kind:'received',center:id,bank:'wrong account'},config),'테스트은행 '+bank.bankAccount);
  }
  assert.equal(bankForVenue({...config,venueBankAccounts:{}},'동부'),null);
  assert.equal(bankForVenue({...config,venueBankAccounts:{동부:null}},'동부'),null);
  assert.equal(bankForVenue({...config,venueBankAccounts:{국제:null}},'국제'),null);
  assert.equal(bankForVenue(config,'unknown'),null);
  assert.equal(bankForReceivedNotice({role:'admin',kind:'received',center:'국제'},config),'');
});
test('stored malformed manager scope fails closed; only missing field is legacy',()=>{
 assert.deepEqual(managedVenueIds({isAdmin:true,managedCenters:null}),[]);
 assert.deepEqual(managedVenueIds({isAdmin:true,managedCenters:'국제'}),[]);
 assert.deepEqual(managedVenueIds({isAdmin:true,managedCenters:[]}),[]);
 assert.deepEqual(managedVenueIds({isAdmin:true}),['국제']);
 assert.deepEqual(managedVenueIds({isAdmin:true,managedCenters:['동부','원도심']}),['동부','원도심']);
});
test('four venue SMS routes use exact chosen venue and refuse missing/malformed contacts',async()=>{
  const effects=[],alerts=[];const c={window:{venueContactPhones:Object.fromEntries(ids.map((id,i)=>[id,{mode:'custom',phone:'010-1111-000'+(i+1)}]))},admPh:'010-2222-2222',
    navigator:{userAgent:'Android'},APP_ENV:{isDevelopment:true},devEffect:(_,uri)=>effects.push(uri),alert:s=>alerts.push(s),
    CENTERS:Object.fromEntries(ids.map(id=>[id,{name:id+'테니스장'}])),currentCenter:'국제',loadConfig:async()=>{},console};
  vm.createContext(c);vm.runInContext(source('js/venue-policy.js'),c);
  const m=source('js/my-reservations.js');vm.runInContext(m.slice(m.indexOf('async function getAdminPhoneNumber('),m.indexOf('/* [수정] 나의 예약 일괄 취소')),c);
  const h=source('js/booking-helpers.js');vm.runInContext(h.slice(h.indexOf('async function openVenueAdminSms('),h.indexOf('function isWeekendOrHoliday(')),c);
  for(const [i,id] of ids.entries()){
    assert.equal(await c.openVenueAdminSms(id,'테스트 취소'),true);
    assert.ok(effects.at(-1).startsWith('sms:0101111000'+(i+1)+'?body='));
    assert.match(decodeURIComponent(effects.at(-1)),new RegExp(id+'테니스장'));
  }
  c.window.venueContactPhones.동부={mode:'custom',phone:'invalid'};assert.equal(await c.openVenueAdminSms('동부','test'),false);
  assert.equal(effects.length,4);assert.equal(alerts.length,1);
  c.window.venueContactPhones.동부={mode:'shared'};assert.equal(await c.getAdminPhoneNumber('동부'),'01022222222');
  assert.equal(await c.getAdminPhoneNumber('unknown'),'');
});
