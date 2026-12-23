
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import {initializeTestEnvironment,assertFails,assertSucceeds} from '@firebase/rules-unit-testing';
import {doc,setDoc,updateDoc,getDoc,serverTimestamp} from 'firebase/firestore';
assert.equal(process.env.FIRESTORE_EMULATOR_HOST,'127.0.0.1:8180');
const projectId='demo-kjtennis-expiry-rules';
const e=await initializeTestEnvironment({projectId,firestore:{host:'127.0.0.1',port:8180,rules:await fs.readFile(new URL('../firestore/production.rules',import.meta.url),'utf8')}});
const write=(db,path,data)=>setDoc(doc(db,path),data);
const update=(db,path,data)=>updateDoc(doc(db,path),data);
const member=e.authenticatedContext('parity-member').firestore();
const owner=e.authenticatedContext('parity-owner',{email:'canyone2@korea.com',auth_time:Math.floor(Date.now()/1000)}).firestore();
const scoped=e.authenticatedContext('parity-scoped').firestore();
const legacy=e.authenticatedContext('parity-legacy').firestore();
const center='능동', date='2031-01-02', slot=(c,t)=>'reservations/'+c+'_'+date+'_1_'+t;
const r=(c,t,more={})=>({center:c,date,court:1,time:t,uid:'parity-member',actorRole:'USER',status:'PENDING',at:serverTimestamp(),paymentUid:'TRANSFER',...more});
try{
 await e.withSecurityRulesDisabled(async c=>{
 const db=c.firestore();
 await write(db,'settings/global',{centerVisibility:{'국제':true,'능동':false,'동부':false,'원도심':false},centerPublicationApprovals:{'국제':true,'능동':false,'동부':false,'원도심':false}});
 for(const [key,d] of Object.entries({'parity-member':{isAdmin:false},'parity-owner':{isAdmin:true},'parity-scoped':{isAdmin:true,managedCenters:['능동','동부']},'parity-legacy':{isAdmin:true}}))await write(db,'users/'+key,d);
 });
 await assertFails(write(member,slot(center,10),r(center,10)));
 await assertFails(write(member,slot(center,11),r('국제',11)));
 await assertFails(write(scoped,slot('국제',12),r(center,12)));
 await assertFails(write(legacy,slot(center,13),r(center,13)));
 await assertSucceeds(write(scoped,slot(center,14),r(center,14,{status:'BOOKED',actorRole:'ADMIN'})));
 await assertSucceeds(write(scoped,slot('동부',14),r('동부',14,{status:'BOOKED',actorRole:'ADMIN'})));
 await assertFails(update(scoped,slot(center,14),{center:'동부'}));
 await assertFails(update(scoped,'settings/global',{'centerVisibility.능동':true,'centerPublicationApprovals.능동':true}));
 await assertFails(update(scoped,'users/parity-scoped',{managedCenters:['국제','능동','동부']}));
 await assertSucceeds(update(scoped,'settings/global',{'venuePolicies.능동':{mode:'shared'}}));
 await assertFails(update(scoped,'settings/global',{'venuePolicies.국제':{mode:'shared'}}));
 await assertSucceeds(update(owner,'users/parity-scoped',{managedCenters:['능동','동부']}));
 await assertSucceeds(update(owner,'settings/global',{'centerVisibility.능동':true,'centerPublicationApprovals.능동':true}));
 await assertSucceeds(write(member,slot(center,15),r(center,15)));
 await assertFails(write(member,slot('동부',15),r('동부',15)));
 await assertFails(write(member,slot(center,16),r(center,16,{court:9})));
 console.log('PASS: 16 scoped/publication/role/slot assertions (loopback emulator only)');
}finally{await e.cleanup();}
