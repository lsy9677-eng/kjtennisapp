import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const ui=readFileSync(new URL('../js/reservation-ui.js',import.meta.url),'utf8');
const between=(a,b)=>ui.slice(ui.indexOf(a),ui.indexOf(b,ui.indexOf(a)));
function fixture(){
    const elements={}; const node=()=>({textContent:'',children:[],style:{display:'flex'},append(...x){this.children.push(...x);}});
    const doc={getElementById(id){return elements[id]??=node()},createElement:node};
    const mode={uid:'owner',center:'국제',date:'2099-01-02'};
    const row=(time,court,status,add={})=>({time,court,status,...mode,at:{seconds:3,nanoseconds:4},...add});
    const data=new Map([
        ['b',row(18,6,'BOOKED')],['a',row(16,5,'BOOKED')],['c',row(18,7,'PENDING')],
        ['other',row(15,1,'BOOKED',{uid:'stranger'})],['other-date',row(15,1,'BOOKED',{date:'2099-01-03'})],
    ]);
    const snap=id=>({id,exists:data.has(id),data:()=>data.get(id)});
    const query={
        where:()=>query,doc:id=>({get:async o=>{assert.equal(o.source,'server');return snap(id);}}),
        get:async o=>{assert.equal(o.source,'server');return {docs:[...data.keys()].map(snap)};},
    };
    const target={id:'b',date:mode.date};
    const result={confirmed:[],refund:[],pending:[],close:[],errors:[]};
    const c={window:{cancelTarget:target},currentCenter:mode.center,currentUser:{uid:'owner'},isAdmin:false,document:doc,
        auth:{currentUser:{uid:'owner'}},_reservationUiIsMine:()=>false,db:{collection:()=>query},
        closeModal:id=>result.close.push(id),buildCancelDetailText:t=>t.map(x=>x.id).join(),
        openRefundPopup:t=>result.refund.push(t),requestPendingMemberCancellation:async t=>result.pending.push(t),
        confirm:x=>{result.confirmed.push(x);return true;},alert:x=>result.errors.push(x),
    };
    vm.createContext(c);
    vm.runInContext(
        between('function memberGridSlotStamp','async function requestPendingMemberCancellation')+
        between('let memberCancelPopupSequence=0','function bindMemberCancelHold')+
        between('async function submitCheckedMemberSlots','async function submitMemberCancelSelection'),c);
    return {elements,target,result,ctx:c,data,async display(){
        await c.loadMemberCancelPopup(target,c.memberGridSlotStamp(data.get('b')));
        return elements.memberCancelPopupRows.children;
    }};
}
test('popup shows only the member’s eligible reservations for the selected date, sorted and preselects only clicked time',async()=>{
    const f=fixture(),rows=await f.display();
    assert.equal(rows.length,3);
    assert.deepEqual(rows.map(row=>row.children[1].textContent),['16:00~17:00 · 5코트','18:00~19:00 · 6코트','18:00~19:00 · 7코트']);
    assert.deepEqual(rows.map(row=>row.children[0].checked),[false,true,false]);
    assert.equal(f.elements.memberCancelPopupSubmit.textContent,'선택한 1건 취소 요청');
});
test('two checked confirmed slots go straight to refund review; pending cannot be mixed with confirmed',async()=>{
    const f=fixture(),rows=await f.display();
    rows[2].children[0].checked=true;
    f.elements.memberCancelPopupRows.onchange();
    assert.equal(f.elements.memberCancelPopupSubmit.disabled,true);
    rows[2].children[0].checked=false;
    rows[0].children[0].checked=true;
    f.elements.memberCancelPopupRows.onchange();
    await f.elements.memberCancelPopupSubmit.onclick();
    assert.equal(f.result.confirmed.length,1);
    assert.deepEqual(Array.from(f.result.refund[0],x=>x.id),['a','b']);
    assert.deepEqual(f.result.close,['modalCancel']);
    assert.equal(f.result.pending.length,0);
});
test('a replacement after the checklist opened cannot proceed to refund',async()=>{
    const f=fixture();await f.display();
    f.data.set('b',{...f.data.get('b'),at:{seconds:30}});
    await f.elements.memberCancelPopupSubmit.onclick();
    assert.equal(f.result.refund.length,0);
    assert.equal(f.result.confirmed.length,0);
    assert.match(f.result.errors[0],/예약이 바뀌었어요/);
});

test('administrator clicks one waiting reservation, can select same owner and date only, and sends exact checked identity list to the existing guard',async()=>{
    const js=readFileSync(new URL('../js/admin-actions.js',import.meta.url),'utf8');
    const start=js.indexOf('let adminApprovalPopupSequence=0');
    const file=js.slice(start,js.indexOf('function handleCancelClick',start));
    const el=()=>({textContent:'',children:[],style:{display:'flex'},append(...x){this.children.push(...x);},setAttribute(){}});
    const status=el(),list=el(),button=el(),root={querySelector:s=>s==='p'?status:s==='button'?button:list};
    const date='2099-01-02',center='국제';
    const target={date,id:'x',approvalIdentity:'original'};
    const row=(time,uid,key,extra={})=>({uid,time,date,center,key,name:'동명이인',phone:'01000000000',status:'PENDING',court:2,...extra});
    const records={
        x:row(17,'a','original'), y:row(18,'a','second'), z:row(19,'another','other'),
        done:row(20,'a','booked',{status:'BOOKED'}), elsewhere:row(20,'a','different',{date:'2099-01-03'}),
    };
    const action=[];
    const query={where:()=>query,get:async()=>({docs:Object.entries(records).map(([id,x])=>({id,data:()=>x}))})};
    const c={auth:{currentUser:{uid:'admin'}},currentCenter:center,window:{cancelTarget:target},isAdmin:true,
        db:{collection:()=>query},reservationApprovalIdentity:x=>x.key,memberGridSlotStamp:x=>x.key,confirm:()=>true,alert:()=>{},
        document:{getElementById:id=>id==='adminApproveBtns'?root:el(),createElement:el},
        buildCancelDetailText:()=>'',scheduleLoadDB:()=>{},finishApprove:()=>{},
        approveUnchangedPending:async choices=>{action.push(Array.from(choices,x=>[x.id,x.identity]));return choices;}
    };
    vm.createContext(c);vm.runInContext(file,c);
    await c.loadAdminApprovalPopup(target);
    assert.equal(list.children.length,3);
    assert.deepEqual(list.children.map(row=>row.children[0].checked),[true,false,undefined]);
    assert.equal(list.children[2].children[2].textContent,'예약 확정');
    await button.onclick();
    assert.deepEqual(action[0],[['x','original']]);
    list.children[1].children[0].checked=true;
    list.onchange();
    await button.onclick();
    assert.deepEqual(action[1],[['x','original'],['y','second']]);
    list.children.length=0;
    const booked={date,id:'done',memberStamp:'booked',name:records.done.name,phone:records.done.phone};
    c.window.cancelTarget=booked;
    await c.loadAdminApprovalPopup(booked);
    assert.deepEqual(list.children.map(row=>row.children[0].checked),[false,false,undefined]);
    assert.equal(button.disabled,true);
    assert.equal(action.length,2);
    list.children.length=0;
    records.x.status=records.y.status='BOOKED';
    await c.loadAdminApprovalPopup(booked);
    assert.equal(list.children.length,3);
    assert.equal(button.hidden,true);
    assert.match(status.textContent,/승인할 입금 대기 예약이 없어요/);
});
