// Locked delivery: the host only publishes a lock page and one encrypted file that holds the real app.
// The lock page stores this device's key in the KEYS cache. With it the worker decrypts the app into
// its own cache and serves it from there, with or without a connection. Without the key it serves the lock page.
// A release changes the two lines below (release.js stamps them). The browser then installs this worker anew:
// it fetches every file fresh, past the host's 10 minute browser cache, keeps only the exact files of its
// release and only then takes over, so the app never runs a mix of old and new files.
const CACHE = 'training-20261230-134808';
const SUMS = {"./":"CQcVD6eEfzAYuuoO2j28KdX1Tk9Oi6bI7LMkSDSPW84=","./index.html":"CQcVD6eEfzAYuuoO2j28KdX1Tk9Oi6bI7LMkSDSPW84=","./lock.js":"LEuAy51h43ci7JVwdjVlJ2lt9/miFx2Qe/tgpIqI8m4=","./manifest.webmanifest":"W4XnpsCZWNjW+a03FF0if8Ou+gU7lLWnZfB5pyIjUTI=","./icon-180.png":"NtMxypbWv8Ji1OQYTPqLFdBIns6JRVQYMf22DIE8u8Q=","./icon-512.png":"gpxh1VnX+g+24PFpt8+fyC6tejeCDhRPDlCBolDQBRY=","./app.json":"xk+MTMJf2Czd4Fs6EKfh5g9shH7zkyGkWFeA8d7JhA4="}; // SHA-256 of every file of this release, by the address it is fetched from
const KEYS = 'trainingkey'; // must not start with "training-": activate removes those, and the key has to outlive every release
const SHELL = ['./', './index.html', './lock.js', './manifest.webmanifest', './icon-180.png', './icon-512.png'];
const BUNDLE = './app.json';
// the decrypted app, stored under names the host never serves
const APP = {
  'app.js': { at: './open/app.js', type: 'text/javascript; charset=utf-8' },
  'index.html': { at: './open/index.html', type: 'text/html; charset=utf-8' }, // last: its presence means "unlocked"
};
const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

// Fetches one file fresh and keeps it only when it is exactly the file of this release.
async function store(cache, file) {
  const res = await fetch(file, { cache: 'reload' });
  if (!res.ok) throw new Error(`${file}: ${res.status}`);
  const body = await res.arrayBuffer();
  // For some minutes after a release the host can hand out single files of the release before, or an error page.
  // Then the install fails, the installed version keeps running and the browser tries again at the next update check.
  const sum = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', body))));
  if (sum !== SUMS[file]) throw new Error(`${file} is not the file of this release`);
  // Stored copies tell the page to ask the worker every time instead of reusing a file for 10 minutes.
  // The body is already unpacked, so the transfer headers of the original response must not be kept.
  const headers = new Headers(res.headers);
  headers.set('Cache-Control', 'no-cache');
  headers.delete('Content-Encoding');
  headers.delete('Content-Length');
  await cache.put(file, new Response(body, { status: 200, headers }));
}

// Decrypts the app with this device's key and stores it next to the lock page.
// Resolves to false when the device has no key and rejects with an OperationError when the key does not fit.
async function unlock(cache) {
  const stored = await (await caches.open(KEYS)).match('./key');
  if (!stored) return false;
  if (!(await cache.match(BUNDLE))) await store(cache, BUNDLE); // the device dropped it: fetch it again, checked as at install
  const bundle = await (await cache.match(BUNDLE)).json();
  const key = await crypto.subtle.importKey('raw', await stored.arrayBuffer(), 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(bundle.iv), additionalData: new TextEncoder().encode(bundle.release) }, key, bytes(bundle.data));
  const files = JSON.parse(new TextDecoder().decode(plain));
  // Without an explicit type a text body counts as plain text and the app would show up as source code.
  for (const name of Object.keys(APP)) {
    await cache.put(APP[name].at, new Response(files[name], { headers: { 'Content-Type': APP[name].type, 'Cache-Control': 'no-cache' } }));
  }
  return true;
}

async function precache() {
  // A lagging server of the host can hand out the worker of the release before. Installed over a newer release
  // it would take the app back, and after a change of the code it would throw away the new key.
  // Release names are training-<date>-<time> and sort by time. The first versions of the app used other names
  // (training-v1 ...), which sort behind every date and must not count as newer.
  if ((await caches.keys()).some((k) => /^training-\d{8}-\d{6}$/.test(k) && k > CACHE)) throw new Error('a newer release is installed');
  const cache = await caches.open(CACHE);
  await Promise.all(SHELL.concat(BUNDLE).map((file) => store(cache, file)));
  await unlock(cache).catch(() => false); // a key that does not fit this release: stay locked
}

self.addEventListener('install', (e) => {
  // A failed install leaves nothing behind: its half-filled cache would count as a newer release from then on.
  e.waitUntil(precache().catch(async (err) => { await caches.delete(CACHE); throw err; }));
  self.skipWaiting();
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    // only this app's caches: every project page of the account shares one origin and with it one cache storage
    .then((keys) => Promise.all(keys.filter((k) => k.startsWith('training-') && k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

async function answer(request, url) {
  const cache = await caches.open(CACHE);
  const name = url.pathname.slice(new URL('./', location.href).pathname.length) || 'index.html'; // path inside the app's folder
  if (APP[name]) {
    // Not there yet: on the first unlock the key arrives after this release was installed. Or the device dropped
    // a part of the cache. Either way the app is decrypted on its way out.
    const reopened = () => unlock(cache).catch(async (err) => {
      if (err.name === 'OperationError') await caches.delete(KEYS); // the key does not fit this release: ask for the code again
      return false;
    });
    const hit = (await cache.match(APP[name].at)) || ((await reopened()) && (await cache.match(APP[name].at)));
    if (hit) return hit;
  }
  return (await cache.match(request, { ignoreSearch: true })) || fetch(request);
}

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin) return;
  e.respondWith(answer(e.request, url).catch(() => fetch(e.request))); // cache storage unavailable: the network still works
});
