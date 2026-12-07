import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8');
const js=read('js/admin-actions.js');
const html=read('index.html');
function view(admin,selectable){
    const storage=new Map();
    const document={getElementById(id){
        if(!storage.has(id))storage.set(id,{value:id==='hiddenDate'?'2099-01-02':'',dataset:{},style:{},
            classList:{toggle:(name,on)=>storage.get(id).member=on}});
        return storage.get(id);
    }};
    const c={document,window:{},isAdmin:admin,memberCancelableCell:()=>selectable,_reservationUiCellIsMine:()=>true,openModal(){}};
    const start=js.indexOf('function openCancel(el)');
    vm.createContext(c);vm.runInContext(js.slice(start,js.indexOf('function handleCancelClick',start)),c);
    c.openCancel({dataset:{id:'mock',coll:'reservations',status:'BOOKED',t:'17',c:'3',info:'가상회원'}});
    return storage;
}
test('member mobile cancellation shows booking summary and separate actions in priority order',()=>{
    const v=view(false,true);
    assert.equal(v.get('modalCancel').member,true);
    assert.equal(v.get('memberCancelSummary').textContent,'2099-01-02 · 3코트 · 17:00~18:00 · 예약 확정');
    const actions=v.get('cancelBtnGroup').innerHTML;
    assert(actions.indexOf('취소할 시간 선택')<actions.indexOf('이 시간만 취소 요청'));
    assert.match(actions,/이 날짜 내 예약 전체 취소 요청/);
    assert.match(html,/#modalCancel\.member-cancel-layout #cancelBtnGroup\{flex-direction:column/);
    assert.doesNotMatch(view(false,false).get('cancelBtnGroup').innerHTML,/취소할 시간 선택/);
});
test('admin cancellation retains its edit and existing cancellation controls',()=>{
    const v=view(true,false);
    assert.equal(v.get('modalCancel').member,false);
    assert.equal(v.get('btnEditBook').style.display,'block');
    assert.match(v.get('cancelBtnGroup').innerHTML,/이 예약 1건만 취소/);
});
