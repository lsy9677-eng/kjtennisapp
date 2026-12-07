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
    const c={document,window:{},isAdmin:admin,memberCancelableCell:()=>selectable,_reservationUiCellIsMine:()=>true,openModal(){},loadMemberCancelPopup(){},loadAdminApprovalPopup(){storage.get('adminApproveBtns').loaded=true;}};
    const start=js.indexOf('function openCancel(el)');
    vm.createContext(c);vm.runInContext(js.slice(start,js.indexOf('let adminApprovalPopupSequence',start)),c);
    c.openCancel({dataset:{id:'mock',coll:'reservations',status:'BOOKED',t:'17',c:'3',info:'가상회원'}});
    return storage;
}
test('member mobile cancellation shows booking summary and separate actions in priority order',()=>{
    const v=view(false,true);
    assert.equal(v.get('modalCancel').member,true);
    assert.equal(v.get('memberCancelSummary').textContent,'2099-01-02 내 예약');
    const actions=v.get('cancelBtnGroup').innerHTML;
    assert.match(actions,/memberCancelPopupRows/);
    assert.match(actions,/선택한 예약 취소 요청/);
    assert.doesNotMatch(actions,/이 날짜 내 예약 전체 취소 요청/);
    assert.match(html,/#modalCancel\.member-cancel-layout #cancelBtnGroup\{flex-direction:column/);
    assert.doesNotMatch(view(false,false).get('cancelBtnGroup').innerHTML,/memberCancelPopupRows/);
});
test('admin cancellation retains its edit and existing cancellation controls',()=>{
    const v=view(true,false);
    assert.equal(v.get('modalCancel').member,false);
    assert.equal(v.get('btnEditBook').style.display,'block');
    assert.equal(v.get('adminApproveBtns').style.display,'block');
    assert.equal(v.get('adminApproveBtns').loaded,true);
    assert.match(v.get('cancelBtnGroup').innerHTML,/이 예약 1건만 취소/);
});
