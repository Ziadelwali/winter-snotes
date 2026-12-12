/* Offline shell cache. Holds only encrypted files and public code. Rebuilt on every publish.
   Other pages share this github.io origin (and its caches), so this page's caches
   carry a pp- prefix and only those are ever cleaned up. */
const VERSION = 'v-f243a1f009';
const CACHE = 'pp-' + VERSION;
const SHELL = ['./', './index.html', './unlock.js', './sync.js', './fbconfig.js', './manifest.webmanifest', './icon-192.png', './icon-180.png', './icon-512.png', './icon-maskable-512.png',
  './fonts/dm-sans.woff2', './fonts/dm-mono-400.woff2', './fonts/dm-mono-500.woff2'];
/* Without these the page cannot open offline. If any fails (bad signal), the install fails, so the
   old worker and its cache stay in charge. Icons and fonts are optional. */
const CORE = ['./index.html', './unlock.js', './sync.js', './fbconfig.js', './manifest.webmanifest'];
const PAGE = './index.html';   // the same file as './': downloaded once, stored under both
const FONT_HOSTS = ['fonts.googleapis.com', 'fonts.gstatic.com'];   // older versions loaded fonts from Google

// cache: 'reload' skips the HTTP cache, so a new version never precaches old files
function download(u) {
  return fetch(new Request(u, { cache: 'reload' })).then(function (res) {
    if (!res || !res.ok) throw new TypeError('precache ' + u + ': ' + (res ? res.status : 'no response'));
    return res;
  });
}

self.addEventListener('install', function (e) {
  e.waitUntil((async function () {
    const c = await caches.open(CACHE);
    const core = await Promise.allSettled(CORE.map(async function (u) {
      const res = await download(u);
      if (u === PAGE) await c.put('./', res.clone());
      await c.put(u, res);
    }));
    const failed = core.filter(function (r) { return r.status === 'rejected'; });
    if (failed.length) { await caches.delete(CACHE); throw failed[0].reason; }
    await Promise.all(SHELL.filter(function (u) { return u !== './' && CORE.indexOf(u) < 0; }).map(function (u) {
      return download(u).then(function (res) { return c.put(u, res); }).catch(function () {});
    }));
    await self.skipWaiting();
  })());
});

/* An old unprefixed 'v-' cache is this page's only if everything in it is under this scope (or a font). */
async function legacyMine(name) {
  const scope = self.registration.scope;
  const reqs = await (await caches.open(name)).keys();
  let mine = 0;
  for (const r of reqs) {
    if (r.url.startsWith(scope)) mine++;
    else if (FONT_HOSTS.indexOf(new URL(r.url).hostname) < 0) return false;
  }
  return mine > 0;
}

self.addEventListener('activate', function (e) {
  e.waitUntil((async function () {
    const keys = await caches.keys();
    await Promise.all(keys.map(async function (k) {
      if (k === CACHE) return;
      if (k.startsWith('pp-') || (k.startsWith('v-') && await legacyMine(k))) await caches.delete(k);
    }));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', function (e) {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  const same = url.origin === self.location.origin;
  if (!(same && url.href.startsWith(self.registration.scope))) return;
  // "?fresh=" asks for the live copy: the query-blind cache match below would hand back the old one
  if (url.searchParams.has('fresh')) return;

  // keeps the worker alive until the background refresh has been stored
  let settle; e.waitUntil(new Promise(function (r) { settle = r; }));
  let net = null, stored = null;
  e.respondWith((async function () {
    try {
      const cache = await caches.open(CACHE);
      const hit = await cache.match(req, { ignoreSearch: same });
      net = fetch(req).then(function (res) {
        if (res && (res.ok || res.type === 'opaque')) stored = cache.put(req, res.clone()).catch(function () {});
        return res;
      }).catch(function () { return null; });
      if (hit) return hit;
      const fresh = await net;
      if (fresh) return fresh;
      if (req.mode === 'navigate') {
        const shell = await cache.match('./index.html', { ignoreSearch: true });
        if (shell) return shell;
      }
      return new Response('Offline, and this page has not been saved on this device yet.',
        { status: 503, headers: { 'Content-Type': 'text/plain' } });
    } finally { settle(net && net.then(function () { return stored; })); }
  })());
});
