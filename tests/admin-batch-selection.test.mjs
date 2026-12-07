import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const scripts=['reservation-data','reservation-ui','admin-actions'].map(f=>fs.readFileSync(new URL('../js/'+f+'.js',import.meta.url),'utf8'));
function setup(){
    const node=dataset=>{
        const classes=new Set(['booked']);
        return {dataset,style:{},classList:{contains:k=>classes.has(k),remove:k=>classes.delete(k),
            toggle:(k,on)=>on?classes.add(k):classes.delete(k)}};
    };
    const cells=[node({id:'same',coll:'reservations',c:'1',t:'8',adminBatchIdentity:'A'}),
        node({id:'same',coll:'recurring',c:'2',t:'9',adminBatchIdentity:'B'})];
    const date={value:'2026-12-07'},button={style:{}},toggle={checked:true};
    const c={isAdmin:true,isBatchMode:false,currentCenter:'국제',deleteQueue:[],auth:{currentUser:{uid:'admin'}},
        document:{addEventListener(){},getElementById:k=>({hiddenDate:date,btnBatchExec:button,chkBatchDel:toggle}[k]),
            querySelectorAll:k=>k==='.data-cell'?cells:cells.filter(x=>x.classList.contains('delete-select'))}};
    c.window=c;vm.createContext(c);for(const s of scripts)vm.runInContext(s,c);
    const rerender=()=>vm.runInContext('adminBatchGridScope = adminBatchScope(); renderAdminBatchSelection();',c);
    rerender();c.toggleBatchMode();
    const click=el=>c.onCellClick({target:{closest:()=>el}});
    return {c,cells,date,button,toggle,rerender,click};
}
test('grid batch keeps selected slots through a repaint, distinguishes collections and toggles one slot at a time',()=>{
    const {c,cells,button,rerender,click}=setup();
    click(cells[0]);click(cells[1]);
    assert.equal(button.textContent,'2건 취소');
    for(const cell of cells)cell.classList.remove('delete-select');
    rerender();
    assert.ok(cells.every(cell=>cell.classList.contains('delete-select')));
    click(cells[1]);assert.equal(button.textContent,'1건 취소');
    assert.equal(c.deleteQueue[0].coll,'reservations');
    cells[0].dataset.adminBatchIdentity='replacement';rerender();
    assert.equal(c.deleteQueue.length,0);
});
test('batch does not select a stale slot on a different date and rejected confirmation performs no writes',async()=>{
    const {c,cells,date,button,rerender,click}=setup();
    click(cells[0]);
    let message='';
    c.confirm=text=>{message=text;return false;};
    await c.doBatchDelete();
    assert.match(message,/1코트 8시/);
    assert.equal(c.deleteQueue.length,1);
    date.value='2026-12-08';click(cells[1]);assert.equal(c.deleteQueue.length,1);
    rerender();
    assert.equal(c.deleteQueue.length,0);assert.equal(button.disabled,true);
    click(cells[1]);assert.equal(c.deleteQueue[0].date,'2026-12-08');
});

test('permanent recurring cancellation keeps its warning and existing ALL action',()=>{
    assert.match(scripts[2],/recurring-delete-button[^>]+handleCancelClick\('ALL'\)[^>]+>정기 대관 전체 취소 \(영구 삭제\)/);
    assert.match(scripts[2],/다른 요일도 함께 없어질 수 있어요/);
});
