import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const data=read('js/reservation-data.js');
function app(){
    const date='2099-01-01',center='국제';
    const el={hiddenDate:{value:date},btnRefreshReservations:{disabled:false,textContent:'새로고침'},selCnt:{},btnMainBook:{}};
    const pending=new Map(),painted=[],fetches=[];
    let seq=0, rows={reservations:[],recurring:[]}, delay=null;
    const snapshot=(rows)=>({forEach:fn=>rows.forEach(d=>fn({id:d.id,data:()=>d}))});
    const set=(collection,items)=>rows[collection]=items;
    const c={currentCenter:center,isAdmin:true,isBatchMode:false,adminBatchGridScope:'',currentUser:null,HOLIDAYS:{},
        document:{getElementById:id=>el[id],querySelectorAll:()=>[]},
        db:{collection:coll=>({where(){return this;},get(){
            fetches.push(coll);const result=snapshot(rows[coll]);
            if(delay&&coll===delay.coll){const block=delay;delay=null;return new Promise(resolve=>{block.release=()=>resolve(result);});}
            return Promise.resolve(result);
        }})},
        setTimeout:fn=>{const id=++seq;pending.set(id,fn);return id;},clearTimeout:id=>pending.delete(id),
        updateAdminBatchButton(){},syncAdminBatchScope(){},renderAdminBatchSelection(){},renderMemberCancelSelection(){},
        memberCancelModeCurrent:()=>false,autoScroll(){},updateMyReservations(){},refreshTodayMyReservationCard(){},drawCalendar(){},
        paint:(d,id)=>painted.push(id),console};
    vm.createContext(c);vm.runInContext(data,c);
    const next=async()=>{const current=[...pending.values()];pending.clear();current.forEach(fn=>fn());await c.loadDBTask;};
    const pause=coll=>delay={coll};
    return {c,date,center,el,pending,painted,fetches,set,next,pause};
}
test('multiple slot changes coalesce to one reread of the shown day without polling',async()=>{
    const x=app();await x.c.loadDB();x.fetches.length=0;
    x.c.refreshAfterCourtMutation(x.center,x.date);
    x.c.refreshAfterCourtMutation(x.center,x.date);
    x.c.refreshAfterCourtMutation(x.center,'2099-01-02');
    assert.equal(x.pending.size,1);await x.next();
    assert.deepEqual(x.fetches,['reservations']);assert.equal(x.pending.size,0);
});
test('a refresh during an older reservation read never paints or recaches the obsolete response',async()=>{
    const x=app();x.set('reservations',[{id:'old'}]);const gate=x.pause('reservations');
    const first=x.c.loadDB();
    x.set('reservations',[{id:'new'}]);x.c.refreshAfterCourtMutation(x.center,x.date);
    gate.release();await first;
    assert.deepEqual(x.painted,['new']);
    assert.equal(x.fetches.filter(c=>c==='reservations').length,2);assert.equal(x.pending.size,0);
});
test('admin or member manual refresh loads recurring and regular slots and stays disabled until done',async()=>{
    const x=app();await x.c.loadDB();x.fetches.length=0;
    x.set('recurring',[{id:'new-recurring'}]);const gate=x.pause('recurring');
    const done=x.c.manualRefreshReservations();
    assert.equal(x.el.btnRefreshReservations.disabled,true);gate.release();await done;
    assert.equal(x.el.btnRefreshReservations.disabled,false);
    assert.deepEqual(x.painted,['new-recurring']);assert.deepEqual(x.fetches,['reservations','recurring']);
    const html=read('index.html');
    assert.match(html,/id="scheduleGuide"[\s\S]*?id="btnRefreshReservations" onclick="manualRefreshReservations\(\)"/);
    assert.match(html,/id="view-list"[\s\S]*?id="btnRefreshAdminList" onclick="loadAllRes\(currentResType\)"/);
});

test('background grid refresh never clears a selected booking while confirmation is open',async()=>{
    const x=app();await x.c.loadDB();x.fetches.length=0;
    x.el.modalBook={style:{display:'flex'}};x.c.selected=[{c:1,t:10},{c:1,t:11}];
    x.c.refreshAfterCourtMutation(x.center,x.date);await x.next();
    assert.equal(x.c.selected.length,2);assert.equal(x.c.bookingGridRefreshDeferred,true);assert.equal(x.fetches.length,0);
    x.el.modalBook.style.display='none';await x.c.loadDB();
    assert.equal(x.c.selected.length,0);assert.equal(x.c.bookingGridRefreshDeferred,false);assert.deepEqual(x.fetches,['reservations']);
});
