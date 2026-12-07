import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source=fs.readFileSync(new URL('../js/auth.js',import.meta.url),'utf8');
const old='old@example.test', desired='new@example.test';
function fixture({provider='password',authEmail=old,dev=false,reauthError,reauthHook}={}) {
    const ids=['loginEmailNew','loginEmailCurrentPassword','btnRequestLoginEmailChange','loginEmailChangeStatus',
        'loginEmailChangeFields','loginEmailUnavailable','loginEmailCurrent','userSettingsName','userSettingsPhone',
        'userSettingsAddr','userSettingsNewPw','userSettingsProof'];
    const nodes=Object.fromEntries(ids.map(id=>[id,{value:'',textContent:'',focus(){this.focused=true;}}]));
    const calls=[];
    const user={uid:'owner',email:old,providerData:[{providerId:provider,email:authEmail}],
        async reauthenticateWithCredential(cred){
            assert.equal(cred.email,old);
            assert.equal(cred.password,'test-password');
            calls.push('reauth');if(reauthError)throw reauthError;
            await reauthHook?.();
        },
        async verifyBeforeUpdateEmail(email){calls.push(['verify',email]);},
        async updateEmail(){assert.fail('direct email changes are forbidden');}};
    const con=vm.createContext({
        auth:{currentUser:user},
        APP_ENV:{isDevelopment:dev},
        currentUser:{uid:'owner',email:'contact@example.test',name:'테스트'},
        firebase:{auth:{EmailAuthProvider:{credential:(email,password)=>({email,password})}}},
        db:{collection(){assert.fail('do not change the contact address');}},
        document:{getElementById:id=>nodes[id]??null},
        syncBookingAccessUI(){},
        openModal(id){calls.push(['open',id]);},
        localStorage:{getItem(){return null;}},
        window:{addEventListener(){}},
        console:{log(){}}
    });
    vm.runInContext(source,con,{filename:'js/auth.js'});
    function input(email=desired,password='test-password'){
        nodes.loginEmailNew.value=email;
        nodes.loginEmailCurrentPassword.value=password;
    }
    return {con,user,nodes,calls,input};
}

test('Settings exposes own password account; reauth succeeds before sending verification to new address',async()=>{
    const {con,user,nodes,calls,input}=fixture();
    con.openUserSettings();
    assert.equal(nodes.loginEmailChangeFields.hidden,false);
    assert.equal(nodes.loginEmailUnavailable.hidden,true);
    assert.equal(nodes.loginEmailCurrent.textContent,'현재 로그인 이메일: '+old);
    input();
    await con.requestLoginEmailChange();
    assert.deepEqual(calls,[['open','modalUserSettings'],'reauth',['verify',desired]]);
    assert.equal(nodes.loginEmailCurrentPassword.value,'');
    assert.equal(nodes.btnRequestLoginEmailChange.disabled,false);
    assert.match(nodes.loginEmailChangeStatus.textContent,/링크를 누르기 전에는 기존 주소/);
    assert.equal(user.email,old);
    assert.equal(con.currentUser.email,'contact@example.test');
});

test('social-only, wrong profile account and dev mode cannot send a verification email',async()=>{
    for(const options of [{provider:'google.com'},{authEmail:'mismatch@example.test'},{dev:true},{}]){
        const {con,nodes,calls,input}=fixture(options);
        if(!Object.keys(options).length)con.currentUser={uid:'other'};
        con.openUserSettings();
        input();
        await con.requestLoginEmailChange();
        assert.equal(nodes.loginEmailCurrentPassword.value,'');
        assert.deepEqual(calls,[['open','modalUserSettings']]);
        if(!options.dev)assert.equal(nodes.loginEmailChangeFields.hidden,true);
    }
});

test('invalid address or password failure never sends verification',async()=>{
    const {con,nodes,calls,input}=fixture({reauthError:{code:'auth/wrong-password',message:'untrusted error text'}});
    input(old);
    await con.requestLoginEmailChange();
    assert.deepEqual(calls,[]);
    input();
    await con.requestLoginEmailChange();
    assert.deepEqual(calls,['reauth']);
    assert.equal(nodes.loginEmailCurrentPassword.value,'');
    assert.match(nodes.loginEmailChangeStatus.textContent,/비밀번호가 맞지/);
    assert.doesNotMatch(nodes.loginEmailChangeStatus.textContent,/untrusted/);
});

test('closing settings or switching users during reauthentication cancels and clears the request',async()=>{
    for(const close of [true,false]){
        let resolve;
        const {con,nodes,calls,input}=fixture({reauthHook:()=>new Promise(r=>{resolve=r;})});
        input();
        const pending=con.requestLoginEmailChange();
        assert.equal(nodes.loginEmailCurrentPassword.value,'');
        assert.equal(nodes.btnRequestLoginEmailChange.disabled,true);
        if(close) con.clearLoginEmailChangeFields(true);
        else con.auth.currentUser={uid:'other',email:old};
        resolve();
        await pending;
        assert.deepEqual(calls,['reauth']);
        assert.equal(nodes.btnRequestLoginEmailChange.disabled,false);
    }
});
