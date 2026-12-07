// v10.2: 자동 업데이트/강제 새로고침을 사용하지 않는 안정화 서비스워커
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', event => {
  event.waitUntil(self.clients.claim());
});
self.addEventListener('fetch', () => {});

// Firebase handles background display and notification-link clicks. No app
// authentication, account number, or recipient credential is stored here.
self.addEventListener('notificationclick', event=>{
  if(event.notification.data?.bookingForeground!==true)return;
  event.stopImmediatePropagation();
  event.notification.close();
  event.waitUntil((async()=>{
    const id=event.notification.data.noticeId;
    const notice=typeof id==='string'&&/^[0-9a-f]{64}$/.test(id)?id:'1';
    const url=new URL('/?notice='+notice,self.location.origin).href;
    const windows=await self.clients.matchAll({type:'window',includeUncontrolled:true});
    const client=windows.find(c=>new URL(c.url).origin===self.location.origin);
    if(client){await client.navigate(url);return client.focus();}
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
