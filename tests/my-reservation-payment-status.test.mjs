import {test} from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';

const source=readFileSync(new URL('../js/my-reservations.js',import.meta.url),'utf8');
const atMs=Date.parse('2026-12-08T17:12:00Z');
const terms={sinceMs:atMs-30000,minutes:720};
const requestId='req_test_42';
const key=requestId+':'+atMs/1000+':0';
const fakeDate=class extends Date {static now(){return atMs+1000;}};
function mk(h,status='PENDING',over={}){
    const d={date:'2099-12-09',time:h,court:2,center:'국제',uid:'fixture',name:'Fixture',status,
        requestId,requestSlotCount:2,paymentUid:'TRANSFER',expiryConsentRequestId:requestId,
        expiryPolicySinceMs:terms.sinceMs,expiryMinutes:terms.minutes,
        at:{seconds:atMs/1000,nanoseconds:0,toMillis:()=>atMs},...over};
    return {id:'국제_'+d.date+'_2_'+h,data:()=>d};
}
function fx({docs=[mk(18),mk(19),mk(20,'BOOKED',{requestId:'req_booked_42'})],lookup=async()=>({keys:[]}),policy=terms}={}){
    const make=()=>({style:{},dataset:{},children:[],innerHTML:'',setAttribute(){},
        append(...items){this.children.push(...items);},appendChild(item){this.children.push(item);}});
    const activity=make(),ctx={Date:fakeDate,console,auth:{currentUser:{uid:'fixture'}},currentUser:{uid:'fixture'},
        document:{getElementById:id=>id==='myResList'?activity:make(),createElement:make},
        renderListState(){},getDayName(){return '수';},readBookingDepositReports:lookup,
        isMemberDepositSlot:(id,d)=>d.status==='PENDING'&&d.paymentUid==='TRANSFER',
        loadTransferExpiryTerms:async opts=>{assert.equal(opts.forMyReservations,true);return policy;},
        reveal:()=>{},closeModal(){},goTab(){}, openModal:()=>{},
    };
    let clicked;
    ctx.openMemberDepositNotice=id=>{clicked=id;};
    ctx.window=ctx;
    vm.createContext(ctx);vm.runInContext(source,ctx);ctx._getMyReservationDocs=async()=>docs;
    return {ctx,activity,get clicked(){return clicked;}};
}

test('member reservation card renders verified status, Korea time deadline and existing confirmed badge',async()=>{
    const app=fx();
    await app.ctx.loadMyResData(true);
    await new Promise(setImmediate);
    const [first,second,booked]=app.activity.children;
    const [state,due,button]=first.children[0].children;
    assert.match(state.textContent,/입금 완료 알림 전/);
    assert.equal(button.textContent,'입금 완료 알리기');
    button.onclick();
    assert.match(app.clicked,/_2_18$/);
    assert.match(due.textContent,/2026년 12월 9일 (?:\(수\)|수) 오후 2:12 \(한국시간\)/);
    assert.equal(due.hidden,false);
    assert.equal(second.children[0].children.length,1,'one deadline and action button per reported group');
    assert.match(booked.innerHTML,/예약 확정/);
    assert.equal(booked.children.length,0);
    app.ctx.updateMyReservationDepositReceipt('different',key);
    assert.match(state.textContent,/입금 완료 알림 전/);
    app.ctx.updateMyReservationDepositReceipt('fixture',key);
    assert.match(state.textContent,/입금 확인 요청 완료 · 관리자 승인 대기/);
    assert.equal(button.textContent,'입금 확인 요청 보기');
});

test('unknown receipt is never displayed as unreported; paid/held or changed-policy groups get no deadline',async()=>{
    for(const options of [
        {policy:null},
        {policy:{...terms,sinceMs:terms.sinceMs+1}},
        {docs:[mk(18),mk(19,'PENDING',{expiryHold:true})]},
        {docs:[mk(18)]},
        {docs:[mk(18),mk(19,'BOOKED')]},
    ]){
        const app=fx({...options,lookup:async()=>{throw Error('offline');}});
        await app.ctx.loadMyResData(true);
        await new Promise(setImmediate);
        const [status,due]=app.activity.children[0].children[0].children;
        assert.equal(status.textContent,'입금 알림 상태를 확인하지 못했어요');
        assert.equal(due.hidden,true);
    }
});

test('a late response cannot paint another signed-in member’s cards',async()=>{
    let finish;
    const app=fx({lookup:()=>new Promise(resolve=>finish=resolve)});
    await app.ctx.loadMyResData(true);
    await new Promise(setImmediate);
    const [status]=app.activity.children[0].children[0].children;
    app.ctx.auth.currentUser={uid:'other'};
    app.ctx.currentUser={uid:'other'};
    app.ctx.updateMyReservationDepositReceipt('fixture',key);
    finish({keys:[key]});
    await Promise.resolve();
    assert.match(status.textContent,/확인 중/);
});
