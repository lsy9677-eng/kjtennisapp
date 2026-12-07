import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { initializeTestEnvironment, assertSucceeds, assertFails } from '@firebase/rules-unit-testing';
import { initializeApp, deleteApp } from 'firebase-admin/app';
import { getFirestore, FieldValue, Timestamp as AdminStamp } from 'firebase-admin/firestore';
import { cancelGroup, auditId } from '../expiry-server/core.mjs';
import { doc, getDoc, setDoc, updateDoc, deleteDoc, serverTimestamp, Timestamp, runTransaction } from 'firebase/firestore';

const projectId = 'demo-kjtennis-expiry-rules';
const host = process.env.FIRESTORE_EMULATOR_HOST;
assert.match(host ?? '', /^127\.0\.0\.1:8180$/, 'Run only against the loopback demo emulator, never production');
const e=await initializeTestEnvironment({projectId,firestore:{host:'127.0.0.1',port:8180,
  rules:await fs.readFile(new URL('../firestore/production.rules',import.meta.url),'utf8')}});
const user=e.authenticatedContext('member').firestore(), other=e.authenticatedContext('other').firestore(),
    admin=e.authenticatedContext('approved-admin').firestore(), no=e.unauthenticatedContext().firestore();
const since=Date.now()-120000;
const adminApp=initializeApp({projectId},'expiry-rules-fixtures');
const trustedDb=getFirestore(adminApp);
const policy='_reservationExpiryControl/policy', audit='_reservationExpiryAudit/a1';
const slot='reservations/국제_2030-12-07_1_13', slot2='reservations/국제_2030-12-07_1_14';
const r=(more={})=>({status:'PENDING',uid:'member',actorRole:'USER',center:'국제',date:'2030-12-07',court:1,time:13,
    at:serverTimestamp(),source:'WEB_APP_V10',paymentUid:'TRANSFER',requestId:'abc',requestSlotCount:2,...more});
const consent={expiryPolicySinceMs:since,expiryMinutes:60,expiryConsentRequestId:'abc'};
const get=(db,path)=>getDoc(doc(db,path));
const set=(db,path,data)=>setDoc(doc(db,path),data);
const change=(db,path,data)=>updateDoc(doc(db,path),data);
try {
    await e.withSecurityRulesDisabled(async context=>{
        const db=context.firestore();
        await set(db,'users/approved-admin',{isAdmin:true});
        await set(db,'users/other',{name:'Legacy member'});
        await set(db,'users/old-google',{name:'Legacy Google member',isCitizen:null,verifStatus:''});
        await set(db,policy,{enabled:true,minutes:60,mode:'unapproved',activeSince:Timestamp.fromMillis(since)});
        await set(db,audit,{name:'Synthetic'});
    });
    // Current email/password registration, profile update, and administrator assignment.
    await assertSucceeds(set(user,'users/member',{isAdmin:false,name:'Test',verifStatus:'NONE'}));
    await assertSucceeds(change(user,'users/member',{name:'Updated Test'}));
    await assertSucceeds(change(other,'users/other',{name:'Legacy updated',isAdmin:false,isCitizen:false,verifStatus:'NONE'}));
    const oldGoogle=e.authenticatedContext('old-google').firestore();
    await assertSucceeds(change(oldGoogle,'users/old-google',{name:'Google updated',isAdmin:false,isCitizen:false,verifStatus:'NONE'}));
    await assertFails(change(oldGoogle,'users/old-google',{isCitizen:'true'}));
    await assertFails(change(user,'users/member',{isAdmin:true}));
    await assertFails(change(other,'users/other',{isAdmin:true}));
    await assertFails(set(user,'users/another',{isAdmin:false}));
    await assertFails(set(e.authenticatedContext('new-user').firestore(),'users/new-user',{isAdmin:true}));
    const citizenFixture=e.authenticatedContext('citizen-fixture').firestore();
    const citizenPath='users/citizen-fixture';
    await assertFails(set(citizenFixture,citizenPath,{isCitizen:true,verifStatus:'APPROVED'}));
    await assertSucceeds(set(citizenFixture,citizenPath,{isCitizen:false,verifStatus:'PENDING',proofUrl:'fixture-proof-1'}));
    await assertFails(change(citizenFixture,citizenPath,{isCitizen:true,verifStatus:'APPROVED'}));
    await assertFails(change(citizenFixture,citizenPath,{proofUrl:'fixture-proof-2',isCitizen:true,verifStatus:'PENDING'}));
    await assertFails(change(other,citizenPath,{isCitizen:true,verifStatus:'APPROVED'}));
    await assertSucceeds(change(admin,citizenPath,{isCitizen:true,verifStatus:'APPROVED',proofUrl:'',approvedAt:serverTimestamp()}));
    await assertSucceeds(change(citizenFixture,citizenPath,{email:'new-contact@example.test',citizenNoticeShown:true}));
    await assertFails(change(citizenFixture,citizenPath,{proofUrl:'fixture-proof-2'}));
    await assertSucceeds(change(citizenFixture,citizenPath,{isCitizen:false,verifStatus:'PENDING',proofUrl:'fixture-proof-2',citizenNoticeShown:false}));
    await assertFails(change(citizenFixture,citizenPath,{verifStatus:'APPROVED',approvedAt:serverTimestamp()}));
    await assertSucceeds(change(admin,citizenPath,{isCitizen:false,verifStatus:'REJECTED',proofUrl:''}));
    await assertSucceeds(change(admin,'users/member',{verifStatus:'APPROVED'}));
    // Manual review is attributable and atomic; no member or stand-alone audit can forge it.
    const directPath='users/manual-citizen-fixture';
    const directAuth=e.authenticatedContext('manual-citizen-fixture').firestore();
    await assertSucceeds(set(directAuth,directPath,{isCitizen:false,verifStatus:'NONE'}));
    const auditPath='citizen_audit/manual-fixture';
    const manualAudit={uid:'manual-citizen-fixture',actorUid:'approved-admin',at:serverTimestamp(),
        action:'MANUAL_APPROVED',source:'member_manager_offline_proof'};
    await assertFails(set(directAuth,auditPath,manualAudit));
    await assertFails(set(admin,auditPath,manualAudit));
    await assertSucceeds(runTransaction(admin,async tx=>{
        tx.update(doc(admin,directPath),{isCitizen:true,verifStatus:'APPROVED',approvedAt:serverTimestamp()});
        tx.set(doc(admin,auditPath),manualAudit);
    }));
    await assertFails(get(directAuth,auditPath));
    await assertSucceeds(get(admin,auditPath));
    await assertFails(change(admin,auditPath,{actorUid:'other'}));
    await assertFails(deleteDoc(doc(admin,auditPath)));

    const refundPointer='_privateRefundAccountPointers/manual-citizen-fixture';
    await e.withSecurityRulesDisabled(async ctx=>set(ctx.firestore(),refundPointer,{postId:'SyntheticOnly'}));
    for (const actor of [no,directAuth,other,admin]) {
        await assertFails(get(actor,refundPointer));
        await assertFails(set(actor,refundPointer,{postId:'AnotherFixture'}));
    }
    // Reservation board stays readable; new member entries only claim their own PENDING slots.
    await assertSucceeds(get(no,slot));
    await assertFails(set(no,slot,r()));
    await assertFails(set(user,slot,r({uid:'other'})));
    await assertFails(set(user,slot,r({ownerId:'other'})));
    await assertFails(set(user,slot,r({status:'BOOKED'})));
    await assertFails(set(user,slot,r({approvedAt:serverTimestamp()})));
    await assertFails(set(user,slot,r({...consent,expiryMinutes:1})));
    await assertFails(set(user,slot,r({...consent,expiryConsentRequestId:'wrong'})));
    await assertFails(set(user,slot,r({...consent,paymentUid:'imp_synthetic'})));
    await assertSucceeds(runTransaction(user,async txn=>{
        const one=doc(user,slot), two=doc(user,slot2);
        await Promise.all([txn.get(one),txn.get(two)]);
        txn.set(one,r(consent),{merge:true});
        txn.set(two,r({time:14,...consent}),{merge:true});
    }));
    await assertFails(change(user,slot,{status:'BOOKED'}));
    await assertFails(change(other,slot,{status:'BOOKED'}));
    await assertFails(deleteDoc(doc(user,slot)));
    await assertFails(change(admin,slot,{status:'BOOKED'}));
    await assertFails(change(admin,slot,{status:'BOOKED',approvalRequestId:'another request'}));
    await assertSucceeds(change(admin,slot,{status:'BOOKED',approvalRequestId:'abc',approvedAt:serverTimestamp()}));
    await assertSucceeds(get(user,slot2));
    await assertSucceeds(deleteDoc(doc(admin,slot2)));
    // Existing transfer/card and staff creation remain supported when not enrolled.
    await assertSucceeds(set(user,slot2,r({paymentUid:'imp_synthetic',time:14})));
    await assertSucceeds(change(admin,slot2,{status:'BOOKED',approvedAt:serverTimestamp()}));
    await assertSucceeds(set(admin,'reservations/admin-fixture',{status:'BOOKED',uid:'ADMIN'}));
    // No client, even a staff client, can read or change scheduled-policy or audit data directly.
    for (const actor of [no,user,other,admin]) {
        await assertFails(get(actor,policy));
        await assertFails(set(actor,policy,{enabled:false}));
        await assertFails(get(actor,audit));
        await assertFails(deleteDoc(doc(actor,audit)));
    }
    const ready=Date.now();
    const past=AdminStamp.fromMillis(ready-62*60000);
    const policyActive=AdminStamp.fromMillis(ready-63*60000);
    await trustedDb.doc(policy).set({enabled:true,minutes:60,mode:'unapproved',activeSince:policyActive});
    const track=id=>({expiryPolicySinceMs:policyActive.toMillis(),expiryMinutes:60,expiryConsentRequestId:id,requestId:id,at:past,
        uid:'member',name:'Demo',status:'PENDING',date:'2030-12-07',center:'국제',court:2,time:13,actorRole:'USER',source:'WEB_APP_V10',paymentUid:'TRANSFER',requestSlotCount:1});
    const due=trustedDb.doc('reservations/국제_2030-12-07_2_13');
    const paid=trustedDb.doc('reservations/국제_2030-12-07_2_14');
    await due.set(track('due')); await paid.set({...track('paid'), time:14, status:'BOOKED'});
    assert.equal(await cancelGroup(trustedDb,'due',ready,FieldValue),true);
    assert.equal(await cancelGroup(trustedDb,'due',ready,FieldValue),false);
    assert.equal(await cancelGroup(trustedDb,'paid',ready,FieldValue),false);
    assert.equal((await due.get()).exists,false);
    assert.equal((await paid.get()).data().status,'BOOKED');
    assert.equal((await trustedDb.doc('_reservationExpiryAudit/'+auditId('due')).get()).data().requestId,'due');
    assert.equal((await trustedDb.doc('_reservationExpiryAudit/'+auditId('paid')).get()).exists,false);
    console.log('PASS: atomic expiry in the actual Firestore emulator.');
    console.log('PASS: enrollment, pending/confirmed isolation, legacy booking/approval, private policy and cancellation audit.');
} finally { await e.cleanup(); await deleteApp(adminApp); }
