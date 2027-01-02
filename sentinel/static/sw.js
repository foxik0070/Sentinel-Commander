/* Sentinel — service worker (PWA).
 *
 * Zamerne MINIMALNI: cachuje jen verzovane staticke soubory (/static/...?v=),
 * ktere se podle verze stejne nemeni. HTML stranky ani API se NIKDY necachuji —
 * monitoring nesmi ukazovat stara data jako aktualni. Bez site se misto
 * stranky ukaze jen hlaska, ze server neni dostupny.
 */
const CACHE = 'sentinel-static-v1';

const TOKENS = '/static/tokens.css';      // colours of the offline page, kept for when there is no network

self.addEventListener('install', (e) => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then((c) => c.add(TOKENS)).catch(() => {}));
});

self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (k !== CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});

const OFFLINE = `<!doctype html><html lang="cs" class="auto-theme"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sentinel</title>
<link rel="stylesheet" href="${TOKENS}">
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);
font:16px var(--font);text-align:center;padding:16px}button{margin-top:16px;padding:10px 18px;
border:1px solid var(--accent);background:none;color:var(--accent);border-radius:var(--r-md);font:inherit;cursor:pointer}</style>
</head><body><div><h1 style="font-size:1.3em">Sentinel není dostupný</h1>
<p>Server neodpovídá nebo nejste připojeni k síti. / Server is unreachable.</p>
<button onclick="location.reload()">Zkusit znovu / Retry</button></div></body></html>`;

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  if (url.pathname === TOKENS && !url.search) {
    e.respondWith(fetch(req).catch(() => caches.match(TOKENS)));
    return;
  }

  if (url.pathname.startsWith('/static/') && url.searchParams.has('v')) {
    e.respondWith((async () => {
      const c = await caches.open(CACHE);
      const hit = await c.match(req);
      if (hit) return hit;
      const res = await fetch(req);
      if (res.ok) c.put(req, res.clone());
      return res;
    })());
    return;
  }

  if (req.mode === 'navigate') {
    e.respondWith(fetch(req).catch(() =>
      new Response(OFFLINE, {status: 503, headers: {'Content-Type': 'text/html; charset=utf-8'}})));
  }
});
