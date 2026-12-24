import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
import {refundPublicVenue,refundBoardVenueAllowed,refundPostVenue,refundSelectedSlot,validRefundSelection,refundBookingSlots} from '../push-server/core.mjs';
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const source=read('js/board.js'),server=read('push-server/index.mjs');
const slice=(s,a,b)=>s.slice(s.indexOf(a),s.indexOf(b,s.indexOf(a)));
const now=Date.parse('2026-12-24T12:00:00Z'), center='동부';
const profile={uid:'member',name:'합성 회원',phone:'010-1111-1111'};
const base={center,date:'2026-12-25',court:7,time:10,status:'BOOKED',uid:'member',ownerId:'member',requestId:'synthetic',at:{seconds:1,nanoseconds:2}};
const id=[center,base.date,base.court,base.time].join('_');
const open={centerVisibility:{동부:true,능동:true},centerPublicationApprovals:{동부:true}};
test('board venue is open only with matching publication flags; admin can preview all known venues without write rights',()=>{
 assert.equal(refundPublicVenue(open,'동부'),true);assert.equal(refundPublicVenue(open,'능동'),false);
 assert.equal(refundBoardVenueAllowed(open,profile,'국제'),true);
 assert.equal(refundBoardVenueAllowed(open,profile,'능동'),false);
 assert.equal(refundBoardVenueAllowed(open,{isAdmin:true,managedCenters:['동부']},'능동'),true);
 assert.equal(refundBoardVenueAllowed(open,{isAdmin:true},'unknown'),false);
});
test('server trusts private venue only, preserves international historical request, and skips missing or malformed private records',()=>{
 assert.equal(refundPostVenue({privateRefund:true,center:'국제'},{center:'동부'}),'동부');
 assert.equal(refundPostVenue({privateRefund:true},{title:'legacy'}),'국제');
 assert.equal(refundPostVenue({privateRefund:true},null),null);
 assert.equal(refundPostVenue({privateRefund:true},{center:'unknown'}),null);
 assert.equal(refundPostVenue({cancelCenter:'원도심'},null),'원도심');
 assert.equal(refundPostVenue({},null),'국제');
});
test('only authenticated owner qualifies; legacy unlinked identity cannot select; status, date, court and venue validated',()=>{
 assert.equal(refundSelectedSlot(base,id,'member',profile,center,now).status,'BOOKED');
 for(const d of [{...base,ownerId:'another',uid:'another',name:profile.name,phone:profile.phone},
     {...base,status:'CANCELED'},{...base,center:'국제'},{...base,court:8},{...base,date:'2026-12-20'}])
   assert.equal(refundSelectedSlot(d,id,'member',profile,center,now),null);
 assert.equal(refundSelectedSlot({...base,ownerId:null,uid:'ADMIN',name:profile.name,phone:'01011111111'},id,'member',profile,center,now),null);
 assert.equal(refundSelectedSlot({...base,ownerId:null,uid:'ADMIN',name:profile.name,phone:'01099999999'},id,'member',profile,center,now),null);
});
test('auto request cannot carry stale, foreign, expired or mixed-venue selected records; exact structured rows required',()=>{
 const row=refundSelectedSlot(base,id,'member',profile,center,now);
 const selections=[{id,stamp:row.stamp}];
 const docs=[{id,data:base}];
 const slots=refundBookingSlots('[취소 대상]\n- 동부 2026-12-25 7코트 10:00\n------------------');
 assert.equal(validRefundSelection(selections,docs,slots,'member',profile,center,now),true);
 assert.equal(validRefundSelection(selections,[{id,data:{...base,requestId:'replacement'}}],slots,'member',profile,center,now),false);
 assert.equal(validRefundSelection(selections,docs,[{...slots[0],center:'국제'}],'member',profile,center,now),false);
 assert.equal(validRefundSelection(selections,docs,[{...slots[0],time:11}],'member',profile,center,now),false);
 assert.equal(validRefundSelection(selections,docs,slots,'other',profile,center,now),false);
 assert.equal(validRefundSelection(selections,docs,slots,'member',profile,center,Date.parse('2026-12-26T00:00:00Z')),false);
});
test('browser picker uses the same ownership and stale-generation stamp as backend; no other member with same name/phone',()=>{
 const ctx={CENTERS:{동부:{courts:7}},currentUser:profile,Date};
 const pick=vm.runInNewContext(slice(source,'function refundCandidate(','const refundSlotLabel=')+'\nrefundCandidate',ctx);
 const doc=d=>({id,data:()=>d});
 assert.equal(pick(doc(base),'member',center,now).stamp,refundSelectedSlot(base,id,'member',profile,center,now).stamp);
 assert.equal(pick(doc({...base,ownerId:'fremd',name:profile.name,phone:profile.phone}),'member',center,now),null);
 assert.equal(pick(doc({...base,status:'CANCELED'}),'member',center,now),null);
});
test('timestamps keep KST date + exact second and never fabricate time from date-only or missing values',()=>{
 const format=vm.runInNewContext(slice(source,'function formatBoardTimestamp(','// ===== renderOnePost =====')+'\nformatBoardTimestamp',{Date,Intl});
 const seconds=Date.parse('2026-12-24T15:01:02Z')/1000;
 assert.equal(format({seconds,nanoseconds:0}),'2026-12-25 00:01:02');
 assert.equal(format('2026-12-24'),'2026-12-24 (시각 미기록)');
 assert.equal(format(undefined),'작성 시각 미기록');
 assert.equal(format(new Date('2026-12-24T12:34:56Z')),'2026-12-24 21:34:56');
 assert.match(source,/comment.name\+' · '\+formatBoardTimestamp\(comment.at\)/);
 assert.match(source,/vPostTime/);
});
test('page action projects venue only and never writes or returns private body, account, name or user id',async()=>{
 const rows=Array.from({length:25},(_,i)=>({id:String(i).padStart(20,'0'),p:{privateRefund:true,at:{seconds:100-i,nanoseconds:0}}}));
 rows[2].p.at='2026-12-24';
 const privateRows=rows.map((d,i)=>({id:d.id,exists:true,data:()=>({center:i%2===0?'국제':'동부',content:'SHOULD NEVER RETURN',author:'secret',uid:'private',refundAccount:'private account'})}));
 const query={where:()=>query,orderBy:()=>query,limit:()=>query,startAfter:()=>query,select:(...fields)=>{assert.deepEqual(fields,['privateRefund','center','cancelCenter','at','isNotice']);return query;},get:async()=>({empty:false,size:rows.length,docs:rows.map(d=>({id:d.id,data:()=>d.p}))})};
 const ctx={refundBoardVenueAllowed,refundPostVenue,postIdOk:id=>id.length===20,FieldPath:{documentId:()=> '__name__'},Timestamp:class{},
  publicPosts:query,refundPosts:{doc:id=>({id})},db:{collection:name=>({doc:id=>({id,name})}),
   getAll:async(...refs)=>{if(refs[0]?.name==='users')return [{exists:true,data:()=>profile},{data:()=>open}];const options=refs.pop();assert.deepEqual(Array.from(options.fieldMask),['center']);return privateRows.filter(d=>refs.some(r=>r.id===d.id));}},
  HttpsError:class extends Error{constructor(code,message){super(message);this.code=code;}}
 };
 const api=vm.runInNewContext('(async(uid,data)=>{switch(data.action){'+slice(server,"    case 'refundBoardPage':","    case 'saveRefundPost':")+'}})',ctx);
 const r=await api('member',{action:'refundBoardPage',center:'국제',size:20});
 assert.equal(r.rows.length,13);assert.equal(r.next,null);assert.equal(r.rows[1].at,'2026-12-24');
 assert.deepEqual(JSON.parse(JSON.stringify(r.rows[0])),{id:rows[0].id,at:rows[0].p.at,privateRefund:true});
 assert(!/secret|private account|SHOULD NEVER RETURN/.test(JSON.stringify(r)));
 await assert.rejects(api('member',{action:'refundBoardPage',center:'능동',size:20}),{code:'permission-denied'});
});
