import fs from 'node:fs/promises';
import {initializeTestEnvironment,assertFails,assertSucceeds} from '@firebase/rules-unit-testing';
import {doc,setDoc,updateDoc,serverTimestamp,writeBatch,deleteDoc} from 'firebase/firestore';
if(process.env.FIRESTORE_EMULATOR_HOST!=='127.0.0.1:8180')throw Error('loopback only');
const projectId='demo-kjtennis-expiry-rules',e=await initializeTestEnvironment({projectId,firestore:{host:'127.0.0.1',port:8180,rules:await fs.readFile(new URL('../firestore/production.rules',import.meta.url),'utf8')}});
const db=(uid)=>e.authenticatedContext(uid).firestore(),full=db('all-four'),partial=db('partial'),member=db('member'),old=db('legacy');
const d=(db,id)=>doc(db,'users/'+id),settings=db=>doc(db,'settings/global');
try{
 await e.withSecurityRulesDisabled(async ctx=>{
  const a=ctx.firestore();
  for(const [uid,data] of Object.entries({'all-four':{isAdmin:true,managedCenters:['국제','능동','동부','원도심']},partial:{isAdmin:true,managedCenters:['국제','동부']},legacy:{isAdmin:true},member:{isAdmin:false,name:'Fixture',phone:'000',isCitizen:false,verifStatus:'NONE'}}))await setDoc(d(a,uid),data);
  await setDoc(settings(a),{prices:[5000],centerVisibility:{국제:true,능동:false,동부:false,원도심:false},centerPublicationApprovals:{국제:true,능동:false,동부:false,원도심:false}});
  await setDoc(doc(a,'recovery_points/other'),{actorUid:'other',label:'fixture'});
 });
 await assertSucceeds(updateDoc(d(full,'member'),{phone:'111',profileUpdatedAt:serverTimestamp(),profileUpdatedBy:'admin'}));
 await assertFails(updateDoc(d(partial,'member'),{phone:'222'}));
 await assertFails(updateDoc(d(full,'member'),{isAdmin:true}));
 await assertFails(updateDoc(d(full,'partial'),{name:'Changed admin',profileUpdatedAt:serverTimestamp(),profileUpdatedBy:'admin'}));
 await assertFails(updateDoc(d(full,'member'),{phone:123,profileUpdatedAt:serverTimestamp(),profileUpdatedBy:'admin'}));
 await assertFails(updateDoc(d(full,'member'),{phone:'222'}));
 await assertFails(updateDoc(d(full,'partial'),{managedCenters:['국제','능동','동부','원도심']}));
 await assertFails(updateDoc(d(member,'member'),{isAdmin:true}));
 await assertFails(updateDoc(d(full,'member'),{proofUrl:'https://external.invalid/file'}));
 await assertFails(updateDoc(d(full,'member'),{arbitraryField:true}));
 await assertFails(updateDoc(settings(full),{prices:[9999]}));
 await assertFails(updateDoc(settings(full),{'centerVisibility.동부':true,'centerPublicationApprovals.동부':true}));
 await assertFails(deleteDoc(d(full,'member')));
 await assertFails(deleteDoc(doc(full,'recovery_points/other')));
 await assertSucceeds(updateDoc(d(old,'member'),{phone:'222'}));
 const b=writeBatch(full);b.update(d(full,'member'),{isCitizen:true,verifStatus:'APPROVED',proofUrl:'',approvedAt:serverTimestamp()});b.set(doc(full,'citizen_audit/fixture'),{uid:'member',actorUid:'all-four',action:'MANUAL_APPROVED',at:serverTimestamp(),source:'member_manager_offline_proof'});
 await assertSucceeds(b.commit());
 console.log('PASS 16 live-rule-shape directory scope assertions (loopback only)');
}finally{await e.cleanup()}
