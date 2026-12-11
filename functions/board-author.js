const origin='https://tenniskj-app.pages.dev';
const project='tenniskj';
const firebaseWebKey='AIzaSyD_KKxj9MnV_CwvW2Kz5dTENQ15KftKrjE'; // Firebase public web configuration
const root='https://firestore.googleapis.com/v1/projects/'+project+'/databases/(default)/documents';
const oauth='https://oauth2.googleapis.com/token';
const enc=new TextEncoder();
const bytes=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const base64=b=>btoa(String.fromCharCode(...b)).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
const pack=o=>base64(enc.encode(JSON.stringify(o)));
const uidOk=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(s);
const postOk=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(s);
const stringField=(doc,key)=>doc?.fields?.[key]?.stringValue||'';
const asJson=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{
    'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'
}});
let cachedAccess;

async function firestoreToken(env){
    if(cachedAccess?.email===env.FIREBASE_CLIENT_EMAIL&&cachedAccess.end>Date.now())return cachedAccess.token;
    const now=Math.floor(Date.now()/1000), email=env.FIREBASE_CLIENT_EMAIL;
    const unsigned=pack({alg:'RS256',typ:'JWT'})+'.'+pack({iss:email,scope:'https://www.googleapis.com/auth/datastore',aud:oauth,iat:now,exp:now+3600});
    const pem=env.FIREBASE_PRIVATE_KEY.replace(/\\n/g,'\n').replace(/-----[^-]+-----|\s/g,'');
    const key=await crypto.subtle.importKey('pkcs8',bytes(pem),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
    const signature=base64(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,enc.encode(unsigned))));
    const res=await fetch(oauth,{method:'POST',body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion:unsigned+'.'+signature}),signal:AbortSignal.timeout(8000)});
    const data=await res.json();
    if(!res.ok||!data.access_token)throw new Error('Service authorization unavailable');
    cachedAccess={email,token:data.access_token,end:Date.now()+Math.min(3300,Math.max(0,Number(data.expires_in)-60))*1000};
    return cachedAccess.token;
}

async function viewerIdentity(idToken){
    if(!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(idToken)||idToken.length>8000)return null;
    let claims;
    try{claims=JSON.parse(new TextDecoder().decode(bytes(idToken.split('.')[1])));}catch{return null;}
    if(claims?.aud!==project||claims.iss!=='https://securetoken.google.com/'+project||!uidOk(claims.sub))return null;
    const response=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key='+firebaseWebKey,{
        method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({idToken}),signal:AbortSignal.timeout(8000)
    });
    if(!response.ok)return null;
    const user=(await response.json()).users?.[0];
    return user?.localId===claims.sub&&user.disabled!==true&&Number.isFinite(claims.auth_time)&&
        (!user.validSince||claims.auth_time>=Number(user.validSince))?claims.sub:null;
}
async function firestoreRequest(token,url,data){
    const response=await fetch(url,{method:data?'POST':'GET',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},
        ...(data?{body:JSON.stringify(data)}:{}),signal:AbortSignal.timeout(8000)});
    if(response.status===404&&!data)return null;
    if(!response.ok)throw new Error('Firestore lookup unavailable');
    return response.json();
}
function storeFor(token){
    return {
        get:(collection,id,fields)=>firestoreRequest(token,root+'/'+collection+'/'+encodeURIComponent(id)+'?'+fields.map(f=>'mask.fieldPaths='+encodeURIComponent(f)).join('&')),
        async reservations(uid,field){
            const rows=await firestoreRequest(token,root+':runQuery',{structuredQuery:{
                select:{fields:['uid','ownerId','center','date','court','time','status'].map(fieldPath=>({fieldPath}))},
                from:[{collectionId:'reservations'}],where:{fieldFilter:{field:{fieldPath:field},op:'EQUAL',value:{stringValue:uid}}},limit:251
            }});
            return rows.flatMap(row=>row.document?[row.document]:[]);
        }
    };
}
async function proofKey(env){
    return crypto.subtle.importKey('raw',enc.encode(env.FIREBASE_PRIVATE_KEY),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
}
const proofText=(id,uid)=>enc.encode('kjtennis:board-author:v1:'+id+':'+uid);
async function signedAuthor(id,uid,env){
    return uid+'.'+base64(new Uint8Array(await crypto.subtle.sign('HMAC',await proofKey(env),proofText(id,uid))));
}
async function verifiedAuthor(id,proof,env){
    const [uid,signature,...tail]=proof.split('.');
    if(tail.length||!uidOk(uid)||!/^[A-Za-z0-9_-]{43}$/.test(signature||''))return null;
    return await crypto.subtle.verify('HMAC',await proofKey(env),bytes(signature),proofText(id,uid))?uid:null;
}
function phoneDigits(value){
    const input=value.trim().replace(/[\s()-]/g,'').replace(/^\+82/,'0');
    return /^0\d{8,10}$/.test(input)?input:'';
}
function historyRows(groups,uid){
    const unique=new Map(groups.flat().map(doc=>[doc.name,doc]));
    const rows=[...unique.values()].flatMap(doc=>{
        const value=k=>stringField(doc,k);
        const user=value('uid'), owner=value('ownerId');
        if(value('center')!=='국제'||(owner||user)!==uid||(user&&user!==uid)||
            !/^\d{4}-\d{2}-\d{2}$/.test(value('date')))return [];
        const court=value('court')||String(doc.fields?.court?.integerValue||'');
        const time=value('time')||String(doc.fields?.time?.integerValue||'');
        return [{date:value('date'),court:court.slice(0,35),time:time.slice(0,35),status:value('status').slice(0,20)}];
    }).sort((a,b)=>b.date.localeCompare(a.date)||a.time.localeCompare(b.time,'ko',{numeric:true}));
    return {rows:rows.slice(0,50),limited:rows.length>50||groups.some(list=>list.length>=251)};
}
export async function handleBoardAuthor(request,env,deps={viewerIdentity,firestoreToken,storeFor}){
    const url=new URL(request.url);
    if(url.origin!==origin||(request.headers.has('Origin')&&request.headers.get('Origin')!==origin))return asJson({},403);
    if(request.method!=='POST')return asJson({},405);
    const token=request.headers.get('Authorization')?.match(/^Bearer (\S+)$/i)?.[1];
    if(!token)return asJson({},401);
    try{
        const uid=await deps.viewerIdentity(token);
        if(!uid)return asJson({},401);
        const body=await request.text();
        if(body.length>1024)return asJson({},400);
        let input;
        try{input=JSON.parse(body);}catch{return asJson({},400);}
        const {postId,action}=input||{};
        if(!['stamp','contact','history'].includes(action)||(action!=='stamp'&&!postOk(postId)))return asJson({},400);
        if(action==='stamp'){
            if(!env.FIREBASE_PRIVATE_KEY)return asJson({},503);
            const id=base64(crypto.getRandomValues(new Uint8Array(18)));
            return asJson({id,proof:await signedAuthor(id,uid,env)});
        }
        const store=deps.storeFor(await deps.firestoreToken(env));
        const admin=async()=> (await store.get('users',uid,['isAdmin']))?.fields?.isAdmin?.booleanValue===true;
        if(!await admin())return asJson({},403);
        const post=await store.get('posts',postId,['privateRefund','contactProof']);
        if(!post)return asJson({unlinked:true});
        const owner=post.fields?.privateRefund?.booleanValue===true
            ? stringField(await store.get('_privateRefundPosts',postId,['uid']),'uid')
            : await verifiedAuthor(postId,stringField(post,'contactProof'),env);
        if(!uidOk(owner))return asJson({unlinked:true});
        let result;
        if(action==='contact'){
            const member=await store.get('users',owner,['name','phone']);
            result={phone:phoneDigits(stringField(member,'phone')),name:stringField(member,'name').slice(0,60)};
        }else{
            result=historyRows(await Promise.all(['uid','ownerId'].map(field=>store.reservations(owner,field))),owner);
        }
        return await admin()?asJson(result):asJson({},403);
    }catch{
        return asJson({},503);
    }
}
export const onRequest=({request,env})=>handleBoardAuthor(request,env);
