// ShopLedger web app: lets the home-screen app open without internet.
// App files: try the network first (so updates arrive at once), fall back to the saved copy.
// Requests to the shop's Supabase are never touched here.
const CACHE = 'shopledger-app-3.3.10';   // filled in by make_release.sh, so each release starts a fresh copy
const FILES = ['./', './index.html', './app.js', './style.css', './supabase.js', './setup-sql.js', './qrcode.js', './jsQR.js', './html2canvas.min.js', './icon.svg', './icon-192.png', './icon-512.png', './manifest.json'];
self.addEventListener('install', e => { self.skipWaiting(); e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES)).catch(() => {})); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('shopledger-app-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), 4000);
      const res = await fetch(req, { signal: ctl.signal, cache: 'no-store' }); clearTimeout(timer);
      if (res && res.ok) cache.put(req, res.clone());
      return res;
    } catch (err) {
      const hit = await cache.match(req, { ignoreSearch: true }) || (req.mode === 'navigate' && await cache.match('./index.html'));
      if (hit) return hit;
      throw err;
    }
  })());
});
