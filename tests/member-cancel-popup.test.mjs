import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const ui=readFileSync(new URL('../js/reservation-ui.js',import.meta.url),'utf8');
const between=(a,b)=>ui.slice(ui.indexOf(a),ui.indexOf(b,ui.indexOf(a)));
function fixture(){
    const elements={}; const node=()=>({textContent:'',children:[],style:{display:'flex'},append(...x){this.children.push(...x);},setAttribute(key,value){this[key]=value;}});
    const doc={getElementById(id){return elements[id]??=node()},createElement:node};
    const mode={uid:'owner',center:'국제',date:'2099-01-02'};
    const row=(time,court,status,add={})=>({time,court,status,...mode,at:{seconds:3,nanoseconds:4},...add});
    const data=new Map([
        ['b',row(18,6,'BOOKED')],['a',row(19,5,'BOOKED')],['c',row(18,7,'PENDING')],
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
        return elements.memberCancelPopupRows.children.flatMap(group=>group.children.slice(1));
    }};
}
test('popup shows only the member’s eligible reservations for the selected date, sorted and preselects only clicked time',async()=>{
    const f=fixture(),rows=await f.display();
    assert.equal(rows.length,3);
    assert.deepEqual(f.elements.memberCancelPopupRows.children.map(group=>group.children[0].textContent),['5코트','6코트','7코트']);
    assert.deepEqual(rows.map(row=>row.children[1].textContent),['19:00~20:00','18:00~19:00','18:00~19:00']);
    assert.equal(rows[1].children[0]['aria-label'],'6코트 18:00~19:00');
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

test('admin checklist groups by court, checks only the clicked confirmed slot, and approves only checked waiting slots',async()=>{
    const js=readFileSync(new URL('../js/admin-actions.js',import.meta.url),'utf8');
    const start=js.indexOf('let adminApprovalPopupSequence=0');
    const file=js.slice(start,js.indexOf('function handleCancelClick',start));
    const el=()=>({textContent:'',children:[],style:{display:'flex'},classList:{remove(){},add(){}},append(...x){this.children.push(...x);}});
    const status=el(),list=el(),button=el(),edit=el(),cancel=el(),save=el();
    const root={querySelector(s){return s==='p'?status:s.includes('action="approve"')?button:s.includes('action="edit"')?edit:s.includes('action="cancel"')?cancel:list;}};
    const date='2099-01-02',center='국제';
    const row=(time,court,uid,key,extra={})=>({uid,time,court,date,center,key,name:'동명이인',phone:'01000000000',status:'PENDING',...extra});
    const records={
        x:row(17,7,'a','first'), y:row(18,7,'a','second'), z:row(16,4,'another','other'),
        done:row(18,6,'a','booked',{status:'BOOKED'}), elsewhere:row(20,6,'a','different',{date:'2099-01-03'}),
    };
    const booked={date,id:'done',memberStamp:'booked',name:records.done.name,phone:records.done.phone};
    const action=[];
    const query={where:()=>query,get:async()=>({docs:Object.entries(records).map(([id,x])=>({id,data:()=>x}))})};
    const c={auth:{currentUser:{uid:'admin'}},currentCenter:center,window:{cancelTarget:booked},isAdmin:true,
        db:{collection:()=>query},reservationApprovalIdentity:x=>x.key,memberGridSlotStamp:x=>x.key,confirm:()=>true,alert:()=>{},
        document:{getElementById:id=>id==='adminApproveBtns'?root:id==='btnEditBook'?save:el(),createElement:el},
        buildCancelDetailText:()=>'',scheduleLoadDB:()=>{},finishApprove:()=>{},
        approveUnchangedPending:async choices=>{action.push(Array.from(choices,x=>[x.id,x.identity]));return choices;}
    };
    vm.createContext(c);vm.runInContext(file,c);
    await c.loadAdminApprovalPopup(booked);
    assert.equal(list.children.length,2);
    assert.deepEqual(list.children.map(group=>group.children[0].textContent),['6코트','7코트']);
    const done=list.children[0].children[1].children[0];
    const wait=list.children[1].children.slice(1).map(row=>row.children[0]);
    assert.equal(done.checked,true);
    assert.deepEqual(wait.map(x=>x.checked),[false,false]);
    assert.equal(button.disabled,true);
    assert.equal(cancel.disabled,false);
    assert.equal(edit.disabled,false);
    done.checked=false;wait[0].checked=true;list.onchange();
    await button.onclick();
    assert.deepEqual(action[0],[['x','first']]);
    wait[1].checked=true;list.onchange();
    await button.onclick();
    assert.deepEqual(action[1],[['x','first'],['y','second']]);
});
test('checked edit and delete use exact original reservation identity and matching locks, with no writes if one changed',async()=>{
    const js=readFileSync(new URL('../js/admin-actions.js',import.meta.url),'utf8');
    const start=js.indexOf('async function mutateCheckedAdminReservations');
    const file=js.slice(start,js.indexOf('async function loadAdminApprovalPopup',start));
    const date='2099-01-02',center='국제';
    const rows={'r/a':{center,date,time:17,court:3,status:'BOOKED',key:'a'},
                'r/b':{center,date,time:18,court:3,status:'PENDING',key:'b'}};
    const log=[];
    const c={writeCancellationGroup:async(_,docs)=>{if(docs.length>1)log.push(['group',docs.length]);},slotLocksEnabled:true,buildSlotLockId:(center,date,court,time)=>[center,date,court,time].join('_'),reservationApprovalIdentity:d=>d.key,
      db:{collection:name=>({doc:id=>(name==='reservations'?'r/':'lock/')+id}),
        runTransaction:async work=>work({get:async ref=>({ref,exists:true,data:()=>rows[ref]}),
            update:(ref,value)=>log.push(['update',ref,value.name]),delete:ref=>log.push(['delete',ref])})}};
    vm.createContext(c);vm.runInContext(file,c);
    rows['r/b'].status='BOOKED';
    const targets=[{id:'a',identity:'a',status:'BOOKED'},{id:'b',identity:'b',status:'PENDING'}];
    await assert.rejects(c.mutateCheckedAdminReservations(targets,center,()=>true),/예약이 변경/);
    assert.deepEqual(log,[]);
    await c.mutateCheckedAdminReservations([targets[0]],center,()=>true,{name:'가상수정',phone:'000'});
    assert.deepEqual(log,[['update','r/a','가상수정'],['update','lock/국제_2099-01-02_3_17','가상수정']]);
    log.length=0;
    await c.mutateCheckedAdminReservations([targets[0]],center,()=>true);
    assert.deepEqual(log,[['delete','r/a'],['delete','lock/국제_2099-01-02_3_17']]);
    log.length=0;
    rows['r/b'].status='PENDING';
    await c.mutateCheckedAdminReservations(targets,center,()=>true);
    assert.deepEqual(log,[['group',2],['delete','r/a'],['delete','lock/국제_2099-01-02_3_17'],
        ['delete','r/b'],['delete','lock/국제_2099-01-02_3_18']]);
});
