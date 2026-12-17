const CACHE_NAME = "compliahead-multimodal-pwa-v23-3";
const OFFLINE_ASSETS = ["/pwa/index.html", "/pwa/pwa.css", "/pwa/pwa.js", "/pwa/cameraless.js", "/pwa/manifest.webmanifest"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(OFFLINE_ASSETS)));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((names) => Promise.all(names.filter((name) => name !== CACHE_NAME).map((name) => caches.delete(name))))
      .then(() => self.clients.claim())
  );
});

function isNetworkFirst(request) {
  const pathname = new URL(request.url).pathname;
  return request.mode === "navigate" || pathname.endsWith(".html") || pathname.endsWith(".js");
}

function fetchAndCache(request) {
  return fetch(request).then((response) => {
    if (response.ok) {
      const copy = response.clone();
      caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
    }
    return response;
  });
}

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET" || event.request.url.includes("/api/")) {
    return;
  }
  if (isNetworkFirst(event.request)) {
    event.respondWith(fetchAndCache(event.request).catch(() => caches.match(event.request)));
    return;
  }
  event.respondWith(caches.match(event.request).then((cached) => cached || fetchAndCache(event.request)));
});
