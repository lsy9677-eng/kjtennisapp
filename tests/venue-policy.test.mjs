import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
const context = vm.createContext({
    window:{dayPrice:5000,nightPrice:10000,nightStartHour:19,dayStartHour:6,seasonalPricings:[]},
    prices:[[1,2],[3,4],[5,6],[7,8]], bankName:'공통 은행',bankAccount:'공통 계좌',admPh:'공통 연락처',
    useCardPay:true,currentCenter:'국제',HOLIDAYS:{},document:{getElementById:()=>null},console
});
vm.runInContext(fs.readFileSync('js/venue-policy.js','utf8'),context);
const helpers=fs.readFileSync('js/booking-helpers.js','utf8');
vm.runInContext(helpers.slice(helpers.indexOf('function isWeekendOrHoliday(')),context);
const custom={mode:'custom',prices:[100,101,200,201,300,301,400,401],dayPrice:100,nightPrice:200,dayStartHour:6,nightStartHour:18,seasonalPricing:[],bankName:'개별 은행',bankAccount:'개별 계좌',adminPhone:'개별 연락처',useCardPay:false};
test('defaults and explicit shared preserve original prices/merchant/contact',()=>{
    context.window.venuePolicies={국제:{mode:'shared',bankName:'Ignored'}};
    assert.equal(context.getVenuePolicy('국제').bankName,'공통 은행');
    assert.equal(context.getVenuePolicy('능동').useCardPay,true);
    assert.equal(context.getMatrixPriceBySlot('2026-12-23',19,true,'국제'),3);
    assert.equal(context.getMatrixPriceBySlot('2026-12-26',11,false,'능동'),6);
});
test('custom policy only affects designated venue and time bands',async()=>{
    context.window.venuePolicies={능동:custom};
    assert.equal(context.getVenuePolicy('능동').bankAccount,'개별 계좌');
    assert.equal(context.getVenuePolicy('국제').bankAccount,'공통 계좌');
    assert.equal(context.getMatrixPriceBySlot('2026-12-23',18,false,'능동'),201);
    assert.equal(context.getMatrixPriceBySlot('2026-12-26',18,true,'능동'),400);
    assert.equal((await context.getPriceForDate('2026-12-26',18,'능동')).price,400);
    assert.equal(context.getVenuePolicy('능동').useCardPay,false);
});
test('malformed custom settings fail closed, never use another venue account',()=>{
    context.window.venuePolicies={능동:{...custom,bankName:''}};
    assert.throws(()=>context.getVenuePolicy('능동'), /구장별 운영 설정/);
    assert.equal(context.getVenuePolicy('국제').bankName,'공통 은행');
    assert.equal(context.validateVenuePolicy({...custom, prices:[1]}),false);
    assert.equal(context.validateVenuePolicy({...custom, dayStartHour:23}),false);
});
