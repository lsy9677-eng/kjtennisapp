import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const board=readFileSync(new URL('../js/board.js',import.meta.url),'utf8');
const html=readFileSync(new URL('../index.html',import.meta.url),'utf8');
const segment=(a,b)=>board.slice(board.indexOf(a),board.indexOf(b,board.indexOf(a)));
function fixture(){
    const els={rfBankName:{value:'  농협  '},rfAccountNumber:{value:'001 23-4567'},rfAccountHolder:{value:' 가상 회원 '},
        refundFieldError:{},refundAccountForm:{querySelectorAll:()=>[],addEventListener(){}},pstCat:{},pstTitle:{},pstContent:{},pstPwd:{}};
    const events=[];
    for(const [id,el] of Object.entries(els)){
        el.focus=()=>events.push('focus '+id);
        el.setAttribute=(key,value)=>{el[key]=value;};
    }
    const c={currentCenter:'국제',document:{getElementById:id=>els[id]},currentUser:{name:'가상회원',phone:'비공개'},
        tempCancelTargets:[{date:'2099-01-02',court:1,time:17,refundRate:100,refundAmt:1000}],
        closeModal:id=>events.push('close '+id),openWrite:()=>events.push('review'),toggleFileBox:()=>{},
        confirm:()=>true,alert:()=>{}};
    vm.createContext(c);
    vm.runInContext(segment('function formatRefundAccountFields','// ===== checkSecretAndShow')+
        segment('function readRefundAccount','async function showPrivateRefundPost'),c);
    return {c,els,events};
}
test('refund form has three separate blank labelled inputs and a numeric keypad',()=>{
    for(const [id,label] of [['rfBankName','은행'],['rfAccountNumber','계좌번호'],['rfAccountHolder','예금주']]){
        assert(html.includes('<label for="'+id+'">'+label+'</label>'));
        const line=html.match(new RegExp('<input id="'+id+'"[^>]*>'))[0];
        assert.doesNotMatch(line,/\bvalue=/);
    }
    assert.match(html,/id="rfAccountNumber" type="text" inputmode="numeric"/);
});
test('three fields generate a compatible copy row, preserve leading zeros and keep the protected category',()=>{
    const {c,els,events}=fixture();
    c.moveToCancelBoard();
    assert.deepEqual(events,['close modalRefund','review']);
    assert.equal(els.pstCat.value,'취소/환불');
    assert.equal(els.pstCat.disabled,true);
    assert.equal(c.readRefundAccount(els.pstContent.value),'농협 001234567 가상 회원');
    assert.equal(c.readRefundAccount('환불 계좌: 농협 123-4567-8900 기존회원'),'농협 123-4567-8900 기존회원');
});
test('missing or malformed field stays on refund form and focuses the field',()=>{
    for(const [id,value] of [['rfBankName',' '],['rfAccountNumber','123ABC456'],['rfAccountHolder',' ']]){
        const {c,els,events}=fixture();els[id].value=value;c.moveToCancelBoard();
        assert.deepEqual(events,['focus '+id]);
        assert.equal(els[id]['aria-invalid'],'true');
        assert.equal(typeof els.refundFieldError.textContent,'string');
    }
});

function savedFixture(){
    const ids=['rfBankName','rfAccountNumber','rfAccountHolder'];
    const elements=Object.fromEntries(ids.map(id=>[id,{id,value:''}]));
    const handlers=new Map(),calls=[],callbacks=[];
    const form={
        addEventListener(name,fn){handlers.set(name,fn);},
        removeEventListener(name,fn){if(handlers.get(name)===fn)handlers.delete(name);},
        reset(){handlers.get('reset')?.();for(const id of ids)elements[id].value='';}
    };
    Object.assign(elements,{refundAccountForm:form,modalRefund:{style:{display:'flex'}},pstContent:{value:''}});
    const c={currentCenter:'국제',document:{getElementById:id=>elements[id]},window:{},
        currentUser:{uid:'m1',name:'가상회원'},auth:{currentUser:{uid:'m1'},onAuthStateChanged:fn=>callbacks.push(fn)},
        bookingRefundPost:async action=>{calls.push(action);return new Promise(resolve=>{c.reply=resolve;});},
        closeModal:id=>{elements[id].style.display='none';},console};
    vm.createContext(c);vm.runInContext(board,c);
    return {c,elements,handlers,calls,callbacks,form};
}
test('first refund prefills editable holder; touching any field prevents mixing saved and new account data',async()=>{
    const {c,elements,handlers,calls}=savedFixture();
    const pending=c.prefillRefundAccount();
    assert.equal(elements.rfAccountHolder.value,'가상회원');
    elements.rfBankName.value='직접 쓴 은행';handlers.get('input')({target:elements.rfBankName});
    elements.rfAccountHolder.value='다른 예금주';handlers.get('input')({target:elements.rfAccountHolder});
    c.reply({account:{bank:'기존은행',number:'001239123456',holder:'이전 예금주'}});
    await pending;
    assert.equal(elements.rfBankName.value,'직접 쓴 은행');
    assert.equal(elements.rfAccountNumber.value,'');
    assert.equal(elements.rfAccountHolder.value,'다른 예금주');
    assert.deepEqual(calls,['lastRefundAccount']);
});
test('prior refund account fills all fields and first-time fallback does not invent a bank',async()=>{
    let f=savedFixture(),pending=f.c.prefillRefundAccount();
    f.c.reply({account:{bank:'기존은행',number:'001239123456',holder:'이전 예금주'}});
    await pending;
    assert.deepEqual(['rfBankName','rfAccountNumber','rfAccountHolder'].map(k=>f.elements[k].value),['기존은행','001239123456','이전 예금주']);
    f=savedFixture();pending=f.c.prefillRefundAccount();f.c.reply({account:null});await pending;
    assert.equal(f.elements.rfBankName.value,'');assert.equal(f.elements.rfAccountHolder.value,'가상회원');
});
test('closing and switching accounts reject stale prefill and clear the private draft',async()=>{
    let f=savedFixture(),pending=f.c.prefillRefundAccount();
    f.form.reset();f.c.reply({account:{bank:'기존은행',number:'001239123456',holder:'이전 예금주'}});await pending;
    assert.equal(f.elements.rfAccountNumber.value,'');
    f=savedFixture();pending=f.c.prefillRefundAccount();
    vm.runInContext("privateRefundSmsDraft={uid:'m1'};",f.c);f.elements.pstContent.value='private';
    f.c.auth.currentUser={uid:'m2'};f.callbacks[0](f.c.auth.currentUser);
    f.c.reply({account:{bank:'기존은행',number:'001239123456',holder:'이전 예금주'}});await pending;
    assert.equal(f.elements.rfAccountNumber.value,'');
    assert.equal(f.elements.rfAccountHolder.value,'');
    assert.equal(f.elements.pstContent.value,'');
});
