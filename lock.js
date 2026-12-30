// Lock page: turns the 24 digit code into this device's key, proves the key against the encrypted app
// and stores it for the service worker, which serves the real app from then on.
(function () {
  const KEYS = 'trainingkey'; // same cache name as in sw.js
  const DIGITS = 24;
  const $ = (id) => document.getElementById(id);
  const form = $('unlock');
  const input = $('code');
  const count = $('count');
  const msg = $('msg');
  const button = form.querySelector('button');
  const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const typed = () => input.value.normalize('NFKC').replace(/\D/g, ''); // NFKC: full-width digits from another keyboard count as well
  const say = (text, bad) => { msg.textContent = text; msg.classList.toggle('bad', !!bad); };

  // iOS only: a Safari tab and the app on the Home Screen keep separate storage, so a code entered here does not unlock the app there
  $('tabnote').hidden = navigator.standalone !== false;

  if (!('serviceWorker' in navigator) || !window.caches || !window.crypto || !crypto.subtle) {
    form.hidden = true;
    say('Dieser Browser kann die App nicht öffnen.', true);
    return;
  }
  navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' }).catch(() => {});

  // How often this page has handed over to the worker in a row without the app coming up. Without session storage: never again.
  const handovers = (set) => {
    try { if (set !== undefined) sessionStorage.setItem('lock.handovers', String(set)); return Number(sessionStorage.getItem('lock.handovers')) || 0; } catch (e) { return 9; }
  };

  // Hands the page over to the service worker: it finds the key now and answers the reload with the app.
  // patient: the worker in charge has just served the lock page although a key is stored, so a reload alone will not
  // help. A release that is on its way gets a moment to take over.
  async function start(patient) {
    const wait = (ms) => new Promise((done) => { setTimeout(done, ms); });
    await Promise.race([navigator.serviceWorker.ready, wait(8000)]);
    if (patient || !navigator.serviceWorker.controller) {
      await Promise.race([new Promise((done) => { navigator.serviceWorker.addEventListener('controllerchange', done, { once: true }); }), wait(3000)]);
    }
    handovers(handovers() + 1);
    location.reload();
  }

  // A key is stored and still the lock page came up: the worker was not in charge of this load, or could not open the app.
  caches.open(KEYS).then((cache) => cache.match('./key')).then((key) => {
    if (!key) { handovers(0); return; }
    if (handovers() < 2) { say('Der Code ist gespeichert, die App wird geladen.'); start(!!navigator.serviceWorker.controller); return; }
    say('Der Code ist gespeichert, die App lässt sich aber gerade nicht öffnen. Schließe sie ganz und öffne sie neu. Hilft das nicht, prüfe Verbindung und freien Speicher.', true);
    // no more reloads from here, except when a worker takes over after all
    navigator.serviceWorker.addEventListener('controllerchange', () => location.reload(), { once: true });
  }).catch(() => {});

  input.addEventListener('input', () => {
    count.textContent = `${typed().length} von ${DIGITS}`;
    say('');
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const code = typed();
    if (code.length !== DIGITS) { say(`Der Code hat ${DIGITS} Ziffern, du hast ${code.length} eingegeben.`, true); return; }
    button.disabled = true;
    say('Der Code wird geprüft.');
    try {
      const bundle = await (await fetch('app.json', { cache: 'no-cache' })).json();
      const text = new TextEncoder();
      const base = await crypto.subtle.importKey('raw', text.encode(code), 'PBKDF2', false, ['deriveBits']);
      const raw = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes(bundle.salt), iterations: bundle.iter }, base, 256);
      const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
      // Decrypting proves the code. The result is not kept here: the service worker decrypts again for its own cache.
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(bundle.iv), additionalData: text.encode(bundle.release) }, key, bytes(bundle.data));
      await (await caches.open(KEYS)).put('./key', new Response(raw));
    } catch (err) {
      button.disabled = false;
      const name = err && err.name;
      if (name === 'OperationError') say('Der Code stimmt nicht.', true);
      else if (name === 'SecurityError' || name === 'QuotaExceededError') say('Speichern klappt gerade nicht. Öffne die App vom Home-Bildschirm und nicht im privaten Modus.', true);
      else say('Das hat nicht geklappt. Prüfe die Verbindung und versuche es noch einmal.', true);
      return;
    }
    say('Entsperrt.');
    handovers(0);
    if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
    start();
  });
  button.disabled = false; // the page markup keeps it off until this script listens
})();
