import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const src=fs.readFileSync(new URL('../js/admin-settings.js',import.meta.url),'utf8');
const c=vm.createContext({URL});
vm.runInContext(src.slice(src.indexOf('function trustedMemberProofUrl'),src.indexOf('async function updateCitizenFromMemberManager')),c);
const gs='gs://tenniskj.firebasestorage.app/';
const legacy='https://firebasestorage.googleapis.com/v0/b/tenniskj.firebasestorage.app/o/';
test('new and legacy canonical references remove bearer token and check owner',()=>{
 assert.equal(c.trustedMemberProofUrl('user',gs+'proofs/user/1893016500000.jpg'),gs+'proofs/user/1893016500000.jpg');
 assert.equal(c.trustedMemberProofUrl('user',legacy+encodeURIComponent('proofs/user_proof_1893016500000.jpg')+'?alt=media&token=SYNTHETIC'),gs+'proofs/user_proof_1893016500000.jpg');
 assert.equal(c.trustedMemberProofUrl('user',legacy+encodeURIComponent('proofs/user_proof.jpg')+'?alt=media&token=SYNTHETIC'),gs+'proofs/user_proof.jpg');
 assert.equal(c.trustedMemberProofUrl('user',gs+'proofs/user_proof.jpg'),gs+'proofs/user_proof.jpg');
 for(const bad of [gs+'proofs/other_proof.jpg',gs+'proofs/user_sub_proof.jpg',gs+'proofs/user/1893016500000.jpg.bak',gs+'proofs/other/1893016500000.jpg',gs+'proofs/user/../../1893016500000.jpg',gs+'proofs/user/1893016500000.jpg?token=x',legacy+encodeURIComponent('proofs/user_sub_proof_1893016500000.jpg'),'https://evil.test/proofs/user/1893016500000.jpg','gs://evil-bucket/proofs/user/1893016500000.jpg',legacy+'%ZZ'])
  assert.equal(c.trustedMemberProofUrl('user',bad),'',bad);
});
test('no direct bearer-token rendering survives legacy pending list or new uploader',()=>{
 assert.ok(!src.includes('<img src="'+'$'+'{u.proofUrl}'));
 const auth=fs.readFileSync(new URL('../js/auth.js',import.meta.url),'utf8');
 const upload=auth.slice(auth.indexOf('async function uploadCitizenProof'),auth.indexOf('async function persistCitizenProfile'));
 assert.ok(!upload.includes('getDownloadURL'));
 assert.ok(upload.includes('ownerUid:uid'));
});

test('logout immediately closes member manager and revokes private preview',()=>{
 const auth=fs.readFileSync(new URL('../js/auth.js',import.meta.url),'utf8');
 const logout=auth.slice(auth.indexOf('function doLogout'),auth.indexOf('// Firebase Auth login address'));
 assert.ok(logout.indexOf('window.closeMemberManager()') < logout.indexOf('auth.signOut()'));
});
