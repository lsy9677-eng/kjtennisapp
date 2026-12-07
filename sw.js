// v10.2: 자동 업데이트/강제 새로고침을 사용하지 않는 안정화 서비스워커
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', event => {
  event.waitUntil(self.clients.claim());
});
self.addEventListener('fetch', () => {});

// Handle our push clicks before Firebase's default focus-only behavior.
const isNoticeId=id=>typeof id==='string'&&/^[0-9a-f]{64}$/.test(id);
function bookingClickTarget(notification){
  const data=notification.data||{};
  const fcm=data.FCM_MSG;
  const tag=notification.tag||'';
  const match=/^booking-([0-9a-f]{64})$/.exec(tag);
  const id=[data.noticeId,fcm?.data?.bookingNoticeId,match?.[1]].find(isNoticeId);
  if(id)return id;
  return data.bookingForeground===true||tag==='kjtennis-push-test'?'1':null;
}
function handOffBookingNotice(client,id){
  return new Promise(resolve=>{
    const channel=new MessageChannel();
    const finish=accepted=>{clearTimeout(timer);channel.port1.close();resolve(accepted);};
    const timer=setTimeout(()=>finish(false),450);
    channel.port1.onmessage=e=>finish(e.data?.accepted===true);
    try{client.postMessage({type:'kj-booking-notice',id},[channel.port2]);}
    catch(_){finish(false);}
  });
}
self.addEventListener('notificationclick',event=>{
  const notice=bookingClickTarget(event.notification);
  if(!notice||event.action)return;
  event.stopImmediatePropagation();
  event.notification.close();
  event.waitUntil((async()=>{
    const url=new URL('/?notice='+notice,self.location.origin).href;
    const windows=await self.clients.matchAll({type:'window',includeUncontrolled:true});
    const client=windows.find(c=>new URL(c.url).origin===self.location.origin);
    if(client){
      if(await handOffBookingNotice(client,notice)){
        await client.focus().catch(()=>{});
        return;
      }
      try{
        const navigated=await client.navigate(url);
        if(navigated){await navigated.focus().catch(()=>{});return;}
      }catch(_){}
    }
    return self.clients.openWindow(url);
  })());
});
try {
  if(self.location.origin==='https://tenniskj-app.pages.dev') {
  importScripts('https://www.gstatic.com/firebasejs/9.6.1/firebase-app-compat.js',
    'https://www.gstatic.com/firebasejs/9.6.1/firebase-messaging-compat.js');
  firebase.initializeApp({
    apiKey:'AIzaSyD_KKxj9MnV_CwvW2Kz5dTENQ15KftKrjE', projectId:'tenniskj',
    messagingSenderId:'783970944210', appId:'1:783970944210:web:91d07da54028e6db5c990b',
  });
  firebase.messaging();
  }
} catch (_) { /* app updates still function; device registration reports availability. */ }
