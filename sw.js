var CACHE_NAME='banb-static-v2';
var SHELL=['/','/manifest.webmanifest','/icon.jpeg'];

self.addEventListener('install',function(event){
  event.waitUntil(caches.open(CACHE_NAME).then(function(cache){return cache.addAll(SHELL)}).then(function(){return self.skipWaiting()}))
});

self.addEventListener('activate',function(event){
  event.waitUntil(caches.keys().then(function(keys){
    return Promise.all(keys.filter(function(key){return key!==CACHE_NAME}).map(function(key){return caches.delete(key)}))
  }).then(function(){return self.clients.claim()}))
});

self.addEventListener('fetch',function(event){
  var request=event.request,url=new URL(request.url);
  if(request.method!=='GET'||url.origin!==self.location.origin)return;
  event.respondWith(fetch(request).then(function(response){
    if(response.ok)caches.open(CACHE_NAME).then(function(cache){cache.put(request,response.clone())});
    return response
  }).catch(function(){return caches.match(request).then(function(cached){return cached||Response.error()})}))
});
