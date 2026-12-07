import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
const ui=fs.readFileSync(new URL('../js/reservation-ui.js',import.meta.url),'utf8');
const data=fs.readFileSync(new URL('../js/reservation-data.js',import.meta.url),'utf8');

function selectionFixture(){
    const elements=new Map();
    const getElementById=id=>{
        if(!elements.has(id))elements.set(id,{classList:{contains:()=>false},dataset:{},addEventListener(){},removeEventListener(){}});
        return elements.get(id);
    };
    const ctx={document:{getElementById,addEventListener(){},querySelectorAll:()=>[]},
        selected:[],currentCenter:'국제',isAdmin:false,isBatchMode:false,CENTERS:{동부:{courts:4}},
        canSelectCenter:()=>true,updateBookingContext(){},loadWeeklyWeather(){},loadDB(){},MutationObserver:class{}};
    ctx.window=ctx;
    vm.createContext(ctx);
    vm.runInContext(ui,ctx);
    ctx.stopMemberCancelSelection=()=>{};
    ctx.drawGrid=()=>{};
    return {ctx,getElementById};
}

test('selection summary shows date with each court and time without duplicating the booking preview',()=>{
    const {ctx,getElementById:el}=selectionFixture();
    el('hiddenDate').value='2026-12-09';
    ctx.addSelect(2,18);ctx.addSelect(2,19);ctx.addSelect(1,21);
    ctx.validateSelection();
    assert.equal(el('selectionSummary').textContent,'2026년 12월 9일 (수) · 1코트 21:00–22:00 · 2코트 18:00–20:00 · 총 3시간');
    assert.equal(el('clearSelectionButton').hidden,false);
    assert.equal(el('btnMainBook').disabled,false);
    assert.equal(ctx.formatBookingSelectionDate('2026-02-30'),'');
});

test('venue and day changes do not relabel previous slots as being on the new date',()=>{
    const {ctx,getElementById:el}=selectionFixture();
    el('hiddenDate').value='2026-12-09';
    ctx.addSelect(2,21);
    el('hiddenDate').value='2027-01-01'; // day changed while the grid read is queued
    ctx.validateSelection();
    assert.match(el('selectionSummary').textContent,/2026년 12월 9일 \(수\)/);
    el('centerSel').value='동부';
    ctx.changeCenter();
    assert.equal(el('selectionSummary').textContent,'원하는 시간대를 선택하세요');
    assert.equal(el('clearSelectionButton').hidden,true);
    assert.equal(el('btnMainBook').disabled,true);
    ctx.addSelect(3,21);
    ctx.validateSelection();
    assert.equal(el('selectionSummary').textContent,'2027년 1월 1일 (금) · 3코트 21:00–22:00 · 총 1시간');
    ctx.clearBookingSelection();
    assert.equal(el('selectionSummary').textContent,'원하는 시간대를 선택하세요');
    assert.match(data,/selected = \[\];\s*document\.getElementById\('selCnt'\)\.innerText = "0";\s*document\.getElementById\('btnMainBook'\)\.disabled = true;\s*if \(typeof updateSelectionSummary === 'function'\) updateSelectionSummary\(\);/);
});
