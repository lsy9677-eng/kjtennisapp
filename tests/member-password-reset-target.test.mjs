import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source=readFileSync(new URL('../push-server/index.mjs',import.meta.url),'utf8');
const scope=source.slice(source.indexOf("    case 'memberPasswordResetTarget':"),source.indexOf("    case 'saveRefundPost':"));
function app({role=true,profile={email:'not-the-login@example.test'},user={email:'real@example.test',providerData:[{providerId:'password',email:'real@example.test'}]}}={}){
    let count=0,calls=0;
    const c={adminRole:async()=>Array.isArray(role)?role[count++]:role,
        db:{collection:()=>({doc:()=>({get:async()=>({data:()=>profile})})})},
        getAuth:()=>({getUser:async()=>{calls++;return user;}}),
        HttpsError:class extends Error{constructor(code,message){super(message);this.code=code;}}};
    vm.createContext(c);
    const check=vm.runInContext('(async(uid,data)=>{switch(data.action){'+scope+'}})',c);
    return {go:(targetUid='member',uid='admin')=>check(uid,{action:'memberPasswordResetTarget',targetUid}),calls:()=>calls};
}
test('server checks administrator privilege and the exact selected UID before reading Auth',async()=>{
    for(const [f,id,code] of [[app({role:false}),'member','permission-denied'],
        [app(),'some/other','invalid-argument'],[app({profile:{isAdmin:true}}),'other','failed-precondition']]){
        await assert.rejects(f.go(id),{code});assert.equal(f.calls(),0);
    }
});
test('reset uses actual password-provider login email, not editable member profile contact',async()=>{
    const result=await app().go();
    assert.equal(result.email,'real@example.test');assert.equal(result.maskedEmail,'r***@example.test');
});
test('social-only, mismatched provider, disabled accounts and lost admin role do not return reset targets',async()=>{
    for(const f of [app({user:{email:'a@example.test',providerData:[{providerId:'google.com',email:'a@example.test'}]}}),
        app({user:{email:'a@example.test',providerData:[{providerId:'password',email:'b@example.test'}]}}),
        app({user:{disabled:true,email:'a@example.test',providerData:[{providerId:'password',email:'a@example.test'}]}})])
        await assert.rejects(f.go(),{code:'failed-precondition'});
    await assert.rejects(app({role:[true,false]}).go(),{code:'permission-denied'});
});
