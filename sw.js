'use strict';
/* Kamyti service worker: caches the app shell only. API traffic is never cached. */
const CACHE = 'kamyti-shell-v22';
const SHELL = ['./', './index.html', './about.html', './privacy.html', './contact.html', './marketing.css', './marketing-entry.js','./marketing-entry.js?v=2','./marketing-session.js?v=1','./marketing.css?v=2', './app.html', './kamyti.html', './profile.html', './app.css', './liquid-glass.css', './app.js','./app.js?v=22','./app.css?v=16','./central-session.js?v=1', './manifest.webmanifest', './icon.svg', './jspdf.umd.min.js'];


function navigationFallback(url,scope=self.registration.scope) {
  const base=new URL(scope);
  if(url.pathname===base.pathname||url.pathname===base.pathname.replace(/\/$/,''))return './index.html';
  const leaf = url.pathname.split('/').filter(Boolean).pop() || '';
  const clean = leaf.replace(/\.html$/i,'');
  if (['app','kamyti','profile','about','privacy','contact'].includes(clean)) return './'+clean+'.html';
  return './index.html';
}
function notificationTarget(raw, scope) {
  const target = new URL(raw || './app.html', scope);
  const base = new URL(scope);
  if(target.origin===base.origin && (target.pathname===base.pathname || target.pathname===new URL('./index.html',scope).pathname)) {
    const app=new URL('./app.html',scope);app.search=target.search;app.hash=target.hash;return app.href;
  }
  return target.href;
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);

  // Never cache API calls: anything cross-origin (the Neon Function lives on
  // another origin) or anything that looks like an API path goes to network.
  if (url.origin !== self.location.origin) return;
  if (/\/(api|auth|me|kamytis|members|payments|cycles|share|health)(\/|$)/.test(url.pathname)) return;

  // Page navigations: network first so updates land, shell as offline fallback.
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req).catch(() => caches.match(req, { ignoreSearch: true })
        .then((hit) => hit || caches.match(navigationFallback(url), { ignoreSearch: true })))
    );
    return;
  }

  // App code/styles: network first so updates land immediately, cache offline.
  if (/\.(js|css)$/.test(url.pathname)) {
    event.respondWith(
      fetch(req).then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put(req, copy));
        }
        return res;
      }).catch(() => caches.match(req, { ignoreSearch: true }))
    );
    return;
  }

  // Other static assets: cache first, refresh in the background.
  event.respondWith(
    caches.match(req, { ignoreSearch: true }).then((cached) => {
      const network = fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then((cache) => cache.put(req, copy));
          }
          return res;
        })
        .catch(() => cached);
      return cached || network;
    })
  );
});

/* ---- v12: push notifications ---- */
self.addEventListener('push', (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; }
  catch (e) { data = { body: event.data ? event.data.text() : '' }; }
  const title = data.title || 'Kamyti';
  const url = data.url || (data.kamytiId ? './kamyti.html?id=' + encodeURIComponent(data.kamytiId) : './app.html');
  const options = {
    body: data.body || '',
    icon: data.icon || './icon.svg',
    badge: data.badge || './icon.svg',
    tag: data.tag || data.type || 'kamyti',
    renotify: true,
    timestamp: Date.now(),
    data: { url: url, kamytiId: data.kamytiId || null, type: data.type || null }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const raw = (event.notification.data && event.notification.data.url) || './app.html';
  const target = notificationTarget(raw,self.registration.scope);
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (client.url === target && 'focus' in client) return client.focus();
      }
      for (const client of clients) {
        if ('navigate' in client && 'focus' in client) {
          return client.navigate(target).then((c) => (c || client).focus());
        }
      }
      return self.clients.openWindow(target);
    })
  );
});

self.addEventListener('pushsubscriptionchange', (event) => {
  const options = event.oldSubscription && event.oldSubscription.options;
  if (!options) return;
  event.waitUntil(
    self.registration.pushManager.subscribe(options).catch(() => {})
  );
});

