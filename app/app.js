// ShopLedger front end — plain JavaScript, no build step.
'use strict';

// ---------- basics ----------
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { v === null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch {} },
};
const S = { user: null, settings: {}, types: {}, items: [], parties: [] };
const isAdmin = () => S.user && S.user.role === 'admin';
const can = p => !!(S.user && S.user.perms && S.user.perms.includes(p));
const canType = t => (S.allowedTypes || []).includes(t);
const BRIDGE = window.AndroidBridge || null; // present inside the Android app
const r2 = n => Math.round((Number(n) || 0) * 100) / 100;
const num = n => Number(n || 0).toLocaleString('en-US', { maximumFractionDigits: 2 });
const money = n => (S.settings.currency || 'Rs') + ' ' + num(n);
const todayStr = () => { const d = new Date(); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10); };
const fmtDate = d => d ? d.split('-').reverse().join('-') : '';
const LINE_TYPES = ['sale', 'purchase', 'sale_return', 'purchase_return', 'estimate', 'sale_order'];
const SALE_SIDE = ['sale', 'sale_return', 'estimate', 'sale_order'];

// ---------- cloud connection (Supabase) ----------
// The shop's data lives in the client's own Supabase project. This device keeps a copy of what it last saw,
// and bills made while offline wait in a queue and upload by themselves when the internet is back.
const LICENSE_PUBLIC_KEY = {"kty":"EC","x":"aEXAFz9CNA8jhpM-7MB8-Vy71YZRKLhKrFCdo5gZJkI","y":"prHi2Gcrrnn51ebgJ2hzpIbt-9U7Hx_6aaUdPs-irjw","crv":"P-256"};
const CFG = (() => { try { return JSON.parse(store.get('sl_cfg') || 'null'); } catch { return null; } })();
let sb = null;
const projectRef = url => { try { const h = new URL(url).hostname; return h.endsWith('.supabase.co') ? h.split('.')[0] : h; } catch { return ''; } };
const loginEmail = u => u.includes('@') ? u.trim().toLowerCase() : u.trim().toLowerCase().replace(/[^a-z0-9._-]/g, '') + '@shop.local';
const isNetErr = e => !e || (!e.code && /fetch|network|load failed|timeout|ECONN|offline|abort/i.test(String(e.message || e)));
function deviceId() { let id = store.get('sl_device_id'); if (!id) { id = 'd' + Math.random().toString(36).slice(2, 10); store.set('sl_device_id', id); } return id; }
const uuid = () => (crypto.randomUUID ? crypto.randomUUID() : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 3 | 8)).toString(16); }));

// --- license ---
const b64uBytes = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
async function checkLicense(key, url) {
  try {
    const [p, sig] = String(key || '').trim().split('.');
    if (!p || !sig) return { ok: false, why: 'This license key is not complete. Copy it again exactly.' };
    const pub = await crypto.subtle.importKey('jwk', LICENSE_PUBLIC_KEY, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const good = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, b64uBytes(sig), new TextEncoder().encode(p));
    if (!good) return { ok: false, why: 'This license key is not valid.' };
    const L = JSON.parse(new TextDecoder().decode(b64uBytes(p)));
    if (L.t) return { ok: false, why: 'This is not a license key.' };
    if (L.r !== '*' && L.r !== projectRef(url)) return { ok: false, why: 'This license key belongs to a different shop database.', L };
    if (L.e && L.e < todayStr()) return { ok: false, why: `This license expired on ${fmtDate(L.e)}. Please renew it.`, L, expired: true };
    return { ok: true, L };
  } catch (e) { return { ok: false, why: 'Could not check the license key: ' + e.message }; }
}

// installer recovery setup key: SLR1.<payload>.<signature>, signed by the License Maker for one shop
async function checkRecoveryKey(key, url) {
  const m = /^SLR1\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(String(key || '').replace(/\s+/g, ''));
  if (!m) return { ok: false, why: 'This is not a recovery setup key. Copy it again from the License Maker (it starts with SLR1.).' };
  try {
    const pub = await crypto.subtle.importKey('jwk', LICENSE_PUBLIC_KEY, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, b64uBytes(m[2]), new TextEncoder().encode(m[1]))) return { ok: false, why: 'This recovery setup key is not valid.' };
    const R = JSON.parse(new TextDecoder().decode(b64uBytes(m[1])));
    if (R.t !== 'rec' || !/^[0-9a-f]{64}$/.test(R.h || '')) return { ok: false, why: 'This is not a recovery setup key.' };
    if (String(R.r).toLowerCase() !== projectRef(url).toLowerCase()) return { ok: false, why: 'This recovery key is for a different shop. Make it for Shop ID ' + projectRef(url) + '.' };
    return { ok: true, r: R.r, h: R.h, x: /^[0-9a-f]{64}$/.test(R.x || '') ? R.x : undefined };
  } catch (e) { return { ok: false, why: 'Could not check the key: ' + e.message }; }
}

// --- offline cache & queue ---
const CACHE_KEYS = /^\/(me|items|parties|dashboard|txns(\/[0-9a-f-]{36})?|parties\/[0-9a-f-]{36}(\/ledger)?|fixups|print\/stations)$/;
const cache = {
  all() { try { return JSON.parse(store.get('sl_cache') || '{}'); } catch { return {}; } },
  get(k) { return this.all()[k]; },
  set(k, v) { const a = this.all(); a[k] = v; try { localStorage.setItem('sl_cache', JSON.stringify(a)); } catch { localStorage.removeItem('sl_cache'); } },
};
const Q = {
  list() { try { return JSON.parse(store.get('sl_queue') || '[]'); } catch { return []; } },
  save(l) { store.set('sl_queue', JSON.stringify(l)); syncBar(); },
  failed() { try { return JSON.parse(store.get('sl_qfail') || '[]'); } catch { return []; } },
};
const OFFLINE_WRITES = [['POST', /^\/txns$/], ['POST', /^\/parties$/], ['POST', /^\/items\/quick$/]];
// a stable key holding a broad "recent bills" copy, so any bill list/filter works offline
const OFFLINE_TXNS = '/txns#offline';
let online = navigator.onLine !== false;

async function rpc(path, method, body, query) {
  const { data, error } = await sb.rpc('api', { p_path: path, p_method: method, p_body: body || {}, p_query: query || {}, p_device: deviceId() });
  if (error) {
    if (isNetErr(error)) { const e = new Error('offline'); e.offline = true; throw e; }
    const m = /^HTTP(\d+)\|([\s\S]*)$/.exec(error.message || '');
    const e = new Error(m ? m[2] : (error.message || 'Request failed')); e.status = m ? Number(m[1]) : 500;
    if (/JWT|jwt|not authenticated|permission denied for function api/i.test(error.message)) e.status = 401;
    throw e;
  }
  // errors that must keep a database write (like a wrong-tries counter) come back as data, not as an exception
  if (data && typeof data === 'object' && data._error) { const e = new Error(data._error); e.status = data._status || 400; throw e; }
  return data;
}
async function api(path, { method = 'GET', body } = {}) {
  const [p, qs] = path.split('?');
  const query = Object.fromEntries(new URLSearchParams(qs || ''));
  const m = method.toUpperCase();
  const queueable = OFFLINE_WRITES.some(([mm, re]) => mm === m && re.test(p)) && !(body && body._noqueue);
  if (queueable && Q.list().length) return queueWrite(p, m, body);   // keep order: older offline bills go first
  if (S.offlineBoot && !(await resumeOnline())) {
    if (queueable) return queueWrite(p, m, body);
    if (m === 'GET') { const c = offlineGet(path, p); if (c !== undefined) return c; }
    throw new Error(m === 'GET' ? 'No internet, and this page was not opened before on this device.' : 'No internet. This action needs a connection; bills, payments and new parties can still be saved offline.');
  }
  try {
    const data = await rpc(p, m, body, query);
    setSync(true);
    if (m === 'GET' && CACHE_KEYS.test(p)) cache.set(path, data);
    return data;
  } catch (e) {
    if (e.offline) {
      setSync(false);
      if (queueable) return queueWrite(p, m, body);
      if (m === 'GET') { const c = offlineGet(path, p); if (c !== undefined) return c; }
      throw new Error(m === 'GET' ? 'No internet, and this page was not opened before on this device.' : 'No internet. This action needs a connection; bills, payments and new parties can still be saved offline.');
    }
    if (e.status === 401 && S.user) { logout(true); throw new Error('Session expired, please log in again'); }
    throw e;
  }
}
function offlineGet(path, p) {
  const pend = pendingTxns();
  const m = /^\/txns\/([0-9a-f-]{36})$/.exec(p);
  if (m && pend[m[1]]) return pend[m[1]];
  let c = cache.get(path);
  if (c === undefined && p === '/txns') {
    // this exact date/search was not opened online, so filter the saved recent bills on the device
    const all = cache.get(OFFLINE_TXNS);
    c = Array.isArray(all) ? filterTxns(all, path.split('?')[1] || '') : [];
  }
  if (p === '/txns' && Array.isArray(c)) c = [...Object.values(pend).map(t => ({ ...t, status: 'pending' })), ...c];
  if (p === '/dashboard' && c) c = { ...c, recent: [...Object.values(pend), ...(c.recent || [])].slice(0, 12) };
  return c;
}
// filter the device's recent-bills copy the same way the server would (date, type, search)
function filterTxns(rows, qs) {
  const q = new URLSearchParams(qs);
  const types = (q.get('type') || '').split(',').filter(Boolean);
  const from = q.get('from') || '', to = q.get('to') || '', text = (q.get('q') || '').toLowerCase();
  return rows.filter(r =>
    (!types.length || types.includes(r.type)) &&
    (!from || r.date >= from) && (!to || r.date <= to) &&
    (!text || (r.number || '').toLowerCase().includes(text) || (r.party_name || '').toLowerCase().includes(text) || String(r.total) === text));
}
// while online, quietly keep on the device what's needed to browse offline: recent bills, the
// dashboard, and the most recent bills in full so they can be opened and reprinted without internet.
async function prefetchOffline() {
  if (!online || !S.user || S.offlineBoot || prefetchOffline.busy) return;
  prefetchOffline.busy = true;
  try {
    const d = new Date(Date.now() - 180 * 86400000);
    const from = new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
    const all = await rpc('/txns', 'GET', null, { from, to: todayStr() });
    if (Array.isArray(all)) {
      cache.set(OFFLINE_TXNS, all);
      await Promise.all(all.slice(0, 30).map(async r => {
        if (cache.get('/txns/' + r.id)) return;
        try { cache.set('/txns/' + r.id, await rpc('/txns/' + r.id, 'GET', null, {})); } catch {}
      }));
    }
    try { cache.set('/dashboard', await rpc('/dashboard', 'GET', null, {})); } catch {}
  } catch {}
  finally { prefetchOffline.busy = false; }
}
const pendingTxns = () => { try { return JSON.parse(store.get('sl_pending') || '{}'); } catch { return {}; } };
function queueWrite(p, m, body) {
  body = { ...(body || {}), id: (body && body.id) || uuid() };
  const q = Q.list(); q.push({ p, m, body, at: Date.now() }); Q.save(q);
  if (p === '/parties') { const party = { ...body, balance: 0, opening_balance: 0, active: true }; S.parties = [...S.parties, party]; cache.set('/parties', S.parties); return party; }
  if (p === '/items/quick') { const it = { id: body.id, name: body.name, unit: body.unit || 'pcs', sale_price: Number(body.sale_price) || 0, wholesale_price: 0, stock: 0, needs_cost: true, active: true }; S.items = [...S.items, it]; cache.set('/items', S.items); return it; }
  // a bill: work out its totals here so it can be shown and printed straight away
  const t = localTxn(body);
  const pend = pendingTxns(); pend[t.id] = t; store.set('sl_pending', JSON.stringify(pend));
  toast('Saved on this device. It will upload when the internet is back.');
  setTimeout(flushQueue, 500);
  return t;
}
function localTxn(b) {
  const T = S.types[b.type] || {}; const party = S.parties.find(x => x.id === b.party_id);
  let items = [], sub = 0, total, paid;
  if (T.lines) {
    items = (b.items || []).filter(l => Number(l.qty) > 0).map(l => { const amount = r2(l.qty * l.rate * (1 - (Number(l.disc_pct) || 0) / 100)); sub += amount; return { ...l, amount }; });
    const disc = r2(Math.min(sub, Number(b.discount) || 0)), tax = r2((sub - disc) * (Number(b.tax_pct) || 0) / 100);
    total = r2(sub - disc + tax); paid = b.paid === undefined || b.paid === '' ? total : r2(b.paid);
    if (!T.party) paid = 0;
    if (!b.party_id && paid < total && ['sale', 'purchase'].includes(b.type)) throw new Error('Cash sale must be fully paid. Select a party for credit (udhaar).');
    Object.assign(b, { _disc: disc, _tax: tax });
  } else { total = r2(b.amount); paid = total; sub = total; if (!(total > 0)) throw new Error('Enter an amount'); }
  if (b.quick) return { id: b.id, type: 'sale', quick: true, number: 'QS (pending)', label: 'Quick Sale', date: todayStr(), party_id: null, party_name: 'Walk-in customer',
    subtotal: r2(sub), discount: 0, tax_pct: 0, tax: 0, total, paid: total, payment_mode: 'Cash', notes: '', items, party_balance: null,
    user_name: S.user && S.user.name, created_at: b.made_at || new Date().toISOString(), offline: true };
  return { id: b.id, type: b.type, number: b.number || 'Pending', label: T.label, date: b.date || todayStr(), party_id: b.party_id || null, party_name: party ? party.name : (b.party_name || (b.type === 'expense' ? '' : 'Cash Customer')),
    party_phone: party && party.phone, subtotal: r2(sub), discount: b._disc || 0, tax_pct: Number(b.tax_pct) || 0, tax: b._tax || 0, total, paid, payment_mode: b.payment_mode || 'Cash',
    category: b.category || null, notes: b.notes || '', items, party_balance: null, user_name: S.user && S.user.name, created_at: new Date().toISOString(), offline: true };
}
let flushing = false;
async function flushQueue() {
  if (flushing || !sb || !S.user || S.offlineBoot) return;   // after an offline start, resumeOnline() renews the login and then uploads
  let q = Q.list(); if (!q.length) return;
  flushing = true; syncBar();
  try {
    while (q.length) {
      const job = q[0];
      try { await rpc(job.p, job.m, job.body, {}); }
      catch (e) {
        if (e.offline) { setSync(false); break; }
        if (e.status === 409 && job.p === '/txns' && job.body && job.body.number) {
          const want = job.body.number; delete job.body.number;
          try { const t = await rpc(job.p, job.m, job.body, {}); toast(`Number ${want} was already used, so the offline bill was saved as ${t.number}`); q = Q.list(); q.shift(); Q.save(q);
            const pend = pendingTxns(); delete pend[job.body.id]; store.set('sl_pending', JSON.stringify(pend)); setSync(true); continue; }
          catch (e2) { if (e2.offline) { job.body.number = want; setSync(false); break; } e = e2; }
        }
        const f = Q.failed(); f.push({ ...job, error: e.message }); store.set('sl_qfail', JSON.stringify(f));   // keep it so nothing is lost
      }
      q = Q.list(); q.shift(); Q.save(q);
      if (job.p === '/txns') { const pend = pendingTxns(); delete pend[job.body.id]; store.set('sl_pending', JSON.stringify(pend)); }
      setSync(true);
    }
    if (!Q.list().length) { toast('All offline entries uploaded ✔'); refreshLists().catch(() => {}); prefetchOffline(); route(true); }
  } finally { flushing = false; syncBar(); }
}
function syncBar() {
  const n = Q.list().length, f = Q.failed().length;
  const txt = (!online ? '📴 Offline' : '') + (n ? ` ⏫${n}` : '') + (f ? ` ⚠${f}` : '');
  $$('.qb').forEach(el => {
    el.textContent = txt.trim(); el.style.display = txt ? '' : 'none';
    el.title = (!online ? 'No internet - you can keep working. ' : '') + (n ? `${n} entr${n > 1 ? 'ies' : 'y'} saved on this device, uploading in the background. ` : '') + (f ? `${f} could not upload - tap to see.` : '');
    el.onclick = f ? () => showFailed() : null;
  });
}
function showFailed() {
  const f = Q.failed();
  modal('Entries that could not upload', `<p class="small muted" style="margin-top:0">These were saved offline but the database refused them (for example an item was deleted). Make them again by hand, then clear this list.</p>
    <div class="tw"><table><tr><th>When</th><th>What</th><th>Reason</th></tr>${f.map(x => `<tr><td>${new Date(x.at).toLocaleString()}</td><td>${esc((S.types[x.body.type] || {}).label || x.p)} ${x.body.total || x.body.amount || ''} ${esc(x.body.party_name || x.body.name || '')}</td><td class="neg">${esc(x.error)}</td></tr>`).join('')}</table></div>
    <div class="actions mt"><button class="btn red" data-x>Clear list</button><button class="btn o" data-c>Close</button></div>`, (el, close) => {
    $('[data-c]', el).onclick = close;
    $('[data-x]', el).onclick = () => { store.set('sl_qfail', null); close(); syncBar(); };
  });
}
window.addEventListener('online', () => { online = true; syncBar(); if (S.offlineBoot) resumeOnline(); else flushQueue(); });
window.addEventListener('offline', () => { online = false; setSync(false); syncBar(); });
setInterval(() => { if (Q.list().length) flushQueue(); }, 15000);
// keep the offline copy fresh through the day (cheap: already-saved bills are skipped)
setInterval(() => { if (online && S.user && !S.offlineBoot) prefetchOffline(); }, 180000);

// live sync: other devices' changes arrive through Supabase Realtime
let rtTimer = null;
function startRealtime() {
  try {
    sb.channel('shop-changes')
      .on('postgres_changes', { event: '*', schema: 'public', table: 'txns' }, onRemoteChange)
      .on('postgres_changes', { event: '*', schema: 'public', table: 'items' }, onRemoteChange)
      .on('postgres_changes', { event: '*', schema: 'public', table: 'parties' }, onRemoteChange)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'print_jobs' }, () => { if (typeof pollStation === 'function') pollStation(); })
      .subscribe();
  } catch {}
}
function onRemoteChange() {
  clearTimeout(rtTimer);
  rtTimer = setTimeout(() => {
    if (!S.user || $('.modal-bg')) return;
    const a = document.activeElement, typing = a && ['INPUT', 'TEXTAREA', 'SELECT'].includes(a.tagName);
    const h = (location.hash || '#/').split('?')[0];
    refreshLists().catch(() => {});
    if (!typing && (h === '#/' || h === '#' || /^#\/(list|parties|party|items|fix)/.test(h))) softRefresh();
  }, 800);
}

function setSync(ok) {
  const el = document.getElementById('sync'); if (!el) return;
  el.className = 'sync ' + (ok ? 'on' : 'off'); el.title = ok ? 'Connected - live' : 'Not connected';
  el.textContent = ok ? '● Live' : '● Offline';
  const m = document.getElementById('sync2'); if (m) { m.className = 'sync ' + (ok ? 'on' : 'off'); m.textContent = ok ? '●' : '● Offline'; }
}
function toast(msg, err) {
  const t = document.createElement('div'); t.className = 'toast' + (err ? ' err' : ''); t.textContent = msg;
  document.body.appendChild(t); setTimeout(() => t.remove(), err ? 4500 : 2500);
}
const fail = e => toast(e.message || String(e), true);

function modal(title, html, onMount, opts = {}) {
  const bg = document.createElement('div'); bg.className = 'modal-bg';
  bg.innerHTML = `<div class="modal"><h2>${esc(title)}</h2>${html}</div>`;
  if (!opts.locked) bg.addEventListener('mousedown', e => { if (e.target === bg) close(); });
  document.body.appendChild(bg);
  const close = () => bg.remove();
  if (onMount) onMount(bg, close);
  const first = $('input,select,textarea', bg); if (first) setTimeout(() => first.focus(), 30);
  return close;
}
function confirmBox(msg, o = {}) {
  return new Promise(resolve => modal(o.title || 'Please confirm', `<p style="white-space:pre-line">${esc(msg)}</p><div class="actions mt"><button class="btn o" data-n>Cancel</button><button class="btn red" data-y>${esc(o.yes || 'Yes')}</button></div>`,
    (el, close) => { $('[data-y]', el).onclick = () => { close(); resolve(true); }; $('[data-n]', el).onclick = () => { close(); resolve(false); }; }));
}
// ---------- photos of old records / bills (3.3.8) ----------
// Each photo is shrunk on the device (about 150 KB) plus a small preview (about 15 KB), then stored in the shop's own
// Supabase Storage bucket "attach" (free plan: 1 GB per shop). Needs internet; everything else keeps working offline.
const PHOTO_BUCKET = 'attach';
const photoCache = new Map();   // path -> object URL (this session only)
const newId = () => (crypto.randomUUID ? crypto.randomUUID() : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 3 | 8)).toString(16); }));
const kb = n => n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB';
function photoError(e) {
  const m = String((e && (e.message || e.error)) || e || '');
  if (/bucket not found|not found.*bucket/i.test(m)) return new Error('Photos are not switched on for this shop yet. Ask the publisher to run the server update.');
  if (/row-level|unauthori|403/i.test(m)) return new Error('This login is not allowed to add photos.');
  if (/fetch|network|offline|timed? ?out/i.test(m)) return new Error('No internet. Photos need a connection, try again when online.');
  return e instanceof Error ? e : new Error(m || 'Photo failed');
}
function loadImg(file) {
  return new Promise((res, rej) => { const u = URL.createObjectURL(file), im = new Image();
    im.onload = () => { URL.revokeObjectURL(u); res(im); }; im.onerror = () => { URL.revokeObjectURL(u); rej(new Error('This file is not a picture the app can read. Use a JPG or PNG photo.')); }; im.src = u; });
}
function jpegOf(im, maxSide, q) {
  const k = Math.min(1, maxSide / Math.max(im.naturalWidth, im.naturalHeight));
  const c = document.createElement('canvas'); c.width = Math.max(1, Math.round(im.naturalWidth * k)); c.height = Math.max(1, Math.round(im.naturalHeight * k));
  const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.drawImage(im, 0, 0, c.width, c.height);
  return b64ToBytes(c.toDataURL('image/jpeg', q).split(',')[1]);
}
async function shrinkPhoto(file) {
  const im = await loadImg(file);
  let side = 1600, q = 0.72, full = jpegOf(im, side, q);
  while (full.length > 450 * 1024 && side > 900) { side -= 250; q = Math.max(0.55, q - 0.05); full = jpegOf(im, side, q); }   // keep text readable, stay small
  return { full, thumb: jpegOf(im, 320, 0.6) };
}
function photosOnline() { if (!navigator.onLine || !sb) throw new Error('No internet. Photos need a connection, try again when online.'); }
async function uploadPhotos(files, { party_id, txn_id, note } = {}, onStep) {
  photosOnline();
  const store_ = sb.storage.from(PHOTO_BUCKET), done = [];
  for (let i = 0; i < files.length; i++) {
    onStep && onStep(i + 1, files.length);
    const { full, thumb } = await shrinkPhoto(files[i]);
    const folder = party_id || txn_id || 'none', id = newId(), path = `${folder}/${id}.jpg`, tpath = `${folder}/${id}_t.jpg`;
    let r = await store_.upload(path, full.buffer.slice(full.byteOffset, full.byteOffset + full.length), { contentType: 'image/jpeg' });
    if (r.error) throw photoError(r.error);
    r = await store_.upload(tpath, thumb.buffer.slice(thumb.byteOffset, thumb.byteOffset + thumb.length), { contentType: 'image/jpeg' });
    const hasThumb = !r.error;
    try { done.push(await api('/attach', { method: 'POST', body: { party_id, txn_id, note, path, thumb: hasThumb ? tpath : '', size: full.length + (hasThumb ? thumb.length : 0) } })); }
    catch (e) { await store_.remove([path, tpath]).catch(() => {}); throw e; }
  }
  return done;
}
async function photoURL(path) {
  if (photoCache.has(path)) return photoCache.get(path);
  photosOnline();
  const { data, error } = await sb.storage.from(PHOTO_BUCKET).download(path);
  if (error) throw photoError(error);
  const u = URL.createObjectURL(data); photoCache.set(path, u); return u;
}
async function removePhotoFiles(paths) {
  paths = (paths || []).filter(Boolean); if (!paths.length || !sb) return;
  for (let i = 0; i < paths.length; i += 100) await sb.storage.from(PHOTO_BUCKET).remove(paths.slice(i, i + 100)).catch(() => {});
  paths.forEach(p => { const u = photoCache.get(p); if (u) { URL.revokeObjectURL(u); photoCache.delete(p); } });
}
// picker -> preview + note -> upload. opts: { party_id, txn_id, title, onDone }
function pickPhotos(opts) {
  const inp = document.createElement('input'); inp.type = 'file'; inp.accept = 'image/*'; inp.multiple = true; inp.style.display = 'none';
  document.body.appendChild(inp);
  inp.onchange = () => { const files = [...inp.files]; inp.remove(); if (files.length) photoNoteModal(files, opts); };
  inp.click();
}
function photoNoteModal(files, opts) {
  const urls = files.map(f => URL.createObjectURL(f));
  modal('📎 ' + (opts.title || 'Attach photo'), `
    <div class="phgrid">${urls.map(u => `<div class="pht"><img src="${u}" alt=""></div>`).join('')}</div>
    <label class="f">Note (optional)<input name="note" maxlength="300" placeholder="e.g. old register page, March 2025 payments"></label>
    <p class="small muted" style="margin-top:0">${files.length} photo${files.length > 1 ? 's' : ''}. Each is made smaller (about 150 KB) before upload, text stays readable.</p>
    <div class="actions"><button class="btn" data-up>Upload</button><button class="btn o" data-x>Cancel</button></div>`, (el, close) => {
    const done = () => { urls.forEach(u => URL.revokeObjectURL(u)); close(); };
    $('[data-x]', el).onclick = done;
    $('[data-up]', el).onclick = async e => {
      const btn = e.target; btn.disabled = true;
      try {
        await uploadPhotos(files, { party_id: opts.party_id, txn_id: opts.txn_id, note: $('[name=note]', el).value }, (i, n) => { btn.textContent = `Uploading ${i} of ${n}…`; });
        done(); toast(files.length > 1 ? files.length + ' photos saved ✔' : 'Photo saved ✔'); opts.onDone && opts.onDone();
      } catch (er) { btn.disabled = false; btn.textContent = 'Upload'; fail(er); }
    };
  });
}
function photoViewer(a, onChange) {
  modal('📎 ' + (a.note || a.txn_label || 'Photo'), `
    <div class="phview"><div class="muted small" data-load>Loading photo…</div><img alt="" hidden></div>
    <p class="small muted">${a.txn_label ? `<a href="#/view/${a.txn_id}" data-go>${esc(a.txn_label)}</a> · ` : ''}Added ${esc(fmtDate(String(a.created_at).slice(0, 10)))}${a.user_name ? ' by ' + esc(a.user_name) : ''} · ${kb(a.size || 0)}</p>
    <label class="f">Note<input name="note" maxlength="300" value="${esc(a.note || '')}" placeholder="Add a note"></label>
    <div class="actions"><button class="btn o sm" data-sn>Save note</button><button class="btn o sm" data-sh>Share / save</button>
      <button class="btn red sm" data-del>Delete</button><button class="btn o sm" data-x style="margin-left:auto">Close</button></div>`, async (el, close) => {
    $('[data-x]', el).onclick = close;
    $('[data-go]', el) && ($('[data-go]', el).onclick = close);
    $('[data-sn]', el).onclick = async () => { try { await api('/attach/' + a.id, { method: 'PUT', body: { note: $('[name=note]', el).value } }); toast('Note saved'); close(); onChange && onChange(); } catch (e) { fail(e); } };
    $('[data-sh]', el).onclick = async () => { try { const u = await photoURL(a.path); const bytes = new Uint8Array(await (await fetch(u)).arrayBuffer()); shareBytes(bytes, (a.txn_label || 'record').replace(/[^\w]+/g, '_') + '-' + String(a.created_at).slice(0, 10) + '.jpg', 'image/jpeg'); } catch (e) { fail(e); } };
    $('[data-del]', el).onclick = async () => {
      if (!(await confirmBox('Delete this photo? It cannot be brought back.'))) return;
      try { const r = await api('/attach/' + a.id, { method: 'DELETE' }); await removePhotoFiles([r.path, r.thumb]); toast('Photo deleted'); close(); onChange && onChange(); } catch (e) { fail(e); }
    };
    try { const img = $('.phview img', el); img.src = await photoURL(a.path); img.hidden = false; $('[data-load]', el).remove(); }
    catch (e) { $('[data-load]', el).textContent = e.message; }
  });
}
// the "Photos & old records" card on a party page or a bill page
async function photosCard(box, opts) {
  const key = opts.txn_id ? 'txn=' + opts.txn_id : 'party=' + opts.party_id;
  box.className = 'card photos';
  const draw = async () => {
    let list = null, err = '';
    if (!navigator.onLine || S.offlineBoot) err = 'Photos need internet. They will show when you are online.';
    else { try { list = await api('/attach?' + key); } catch (e) { err = /not.*allowed|permission/i.test(e.message) ? '' : e.message; list = list || []; } }
    box.innerHTML = `<div class="phhead"><h3>📎 ${esc(opts.title || 'Photos')}${list && list.length ? ` <span class="muted small">(${list.length})</span>` : ''}</h3>
      <button class="btn o sm" data-add>+ Attach photo</button></div>
      ${err ? `<p class="small muted">${esc(err)}</p>` : ''}
      ${list && !list.length && !err ? `<p class="small muted">${esc(opts.empty || 'No photos yet.')}</p>` : ''}
      <div class="phgrid">${(list || []).map((a, i) => `<button type="button" class="pht" data-i="${i}"><span class="ld"></span><img alt="" hidden>
        <span class="cap">${esc(a.note || a.txn_label || fmtDate(String(a.created_at).slice(0, 10)))}</span></button>`).join('')}</div>`;
    $('[data-add]', box).onclick = () => { try { photosOnline(); pickPhotos({ ...opts, onDone: draw }); } catch (e) { fail(e); } };
    $$('.pht[data-i]', box).forEach(b => b.onclick = () => photoViewer(list[+b.dataset.i], draw));
    for (const b of $$('.pht[data-i]', box)) {
      const a = list[+b.dataset.i];
      photoURL(a.thumb || a.path).then(u => { const im = $('img', b); im.src = u; im.hidden = false; $('.ld', b).remove(); }).catch(() => { $('.ld', b).textContent = '⚠'; });
    }
  };
  await draw();
}

const formData = el => Object.fromEntries($$('[name]', el).map(i => [i.name, i.type === 'checkbox' ? i.checked : i.value]));

// amount in words (Pakistani system: thousand, lakh, crore)
function inWords(n) {
  n = Math.round(Math.abs(Number(n) || 0));
  if (!n) return 'Zero';
  const a = ['', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten', 'Eleven', 'Twelve', 'Thirteen', 'Fourteen', 'Fifteen', 'Sixteen', 'Seventeen', 'Eighteen', 'Nineteen'];
  const b = ['', '', 'Twenty', 'Thirty', 'Forty', 'Fifty', 'Sixty', 'Seventy', 'Eighty', 'Ninety'];
  const two = x => x < 20 ? a[x] : b[Math.floor(x / 10)] + (x % 10 ? ' ' + a[x % 10] : '');
  const three = x => (x >= 100 ? a[Math.floor(x / 100)] + ' Hundred' + (x % 100 ? ' ' : '') : '') + (x % 100 ? two(x % 100) : '');
  const parts = [];
  const crore = Math.floor(n / 1e7); n %= 1e7;
  const lakh = Math.floor(n / 1e5); n %= 1e5;
  const th = Math.floor(n / 1e3); n %= 1e3;
  if (crore) parts.push(three(crore) + ' Crore');
  if (lakh) parts.push(two(lakh) + ' Lakh');
  if (th) parts.push(two(th) + ' Thousand');
  if (n) parts.push(three(n));
  return parts.join(' ');
}

// ---------- boot / auth ----------
async function boot() {
  if (!CFG || !CFG.url || !CFG.key) return renderConnect();
  const lic = await checkLicense(CFG.license, CFG.url);
  if (!lic.ok) return renderConnect(lic.why, lic.expired ? lic.L : null, true);
  S.license = lic.L;
  if (!sb) sb = window.supabase.createClient(CFG.url, CFG.key, { auth: { persistSession: true, autoRefreshToken: true, storageKey: 'sl_auth' }, global: { fetch: fetchWithTimeout } });
  // With no internet, renewing an expired login keeps retrying for ~30 s. Don't make the shop wait:
  // after 3.5 s start offline from this device's data; the renewal finishes in the background.
  const gs = sb.auth.getSession();
  const first = await Promise.race([gs, new Promise(r => setTimeout(() => r(null), 3500))]);
  if (!first && bootOffline()) return;
  const { data: { session } } = first || await gs;
  if (!session) {
    try {
      const { data, error } = await sb.rpc('shop_status');
      if (error) {
        if (isNetErr(error)) return bootOffline() || renderLogin('No internet. Connect once to log in on this device.');
        if (/shop_status|function|schema cache/i.test(error.message)) return renderConnect('The shop database is not prepared yet. Run the setup script in Supabase first (see the guide).', null, true);
        throw new Error(error.message);
      }
      if (!data.setup) return renderSetup(data.presets);
    } catch (e) { if (isNetErr(e)) return bootOffline() || renderLogin('No internet. Connect once to log in on this device.'); return renderConnect('Could not reach this Supabase project: ' + e.message, null, true); }
    return renderLogin();
  }
  S.offlineBoot = false;
  try {
    const me = await api('/me');
    Object.assign(S, { user: me.user, settings: me.settings, types: me.types, allowedTypes: me.allowedTypes, profitOk: me.profit_ok, reportsOk: me.reports_ok, permList: me.permList, permPresets: me.permPresets });
    document.title = (S.settings.company_name || 'ShopLedger') + ' · ShopLedger';
    await refreshLists();
    renderShell();
    serverCheck(me.schema_version);
    homeScreenHint();
    setTimeout(() => checkUpdate(), 4000);
    window.onhashchange = () => route();
    route();
    syncBar();
    if (!startRealtime.started) { startRealtime.started = true; startRealtime(); }
    flushQueue();
    prefetchOffline();
  } catch (e) { if (!S.user) renderLogin(e.message); else fail(e); }
}
// No internet when the app starts: the login can't be renewed, but it is still saved on this device.
// Start from the data this device already has; renew the login quietly once the internet is back.
function bootOffline() {
  const me = cache.get('/me');
  if (!me || !me.user || !store.get('sl_auth')) return false;
  Object.assign(S, { user: me.user, settings: me.settings, types: me.types, allowedTypes: me.allowedTypes, profitOk: false, reportsOk: false, permList: me.permList, permPresets: me.permPresets, offlineBoot: true });
  S.items = cache.get('/items') || []; S.parties = cache.get('/parties') || [];
  document.title = (S.settings.company_name || 'ShopLedger') + ' · ShopLedger';
  online = false;
  renderShell();
  window.onhashchange = () => route();
  route();
  setSync(false); syncBar();
  toast('No internet - working offline. Bills are saved on this device and upload when the internet is back.');
  clearInterval(bootOffline.t); bootOffline.t = setInterval(resumeOnline, 20000);
  return true;
}
let resuming = null;
function resumeOnline() {
  if (!S.offlineBoot) return Promise.resolve(true);
  if (resuming) return resuming;
  resuming = (async () => {
    try {
      // Is Supabase reachable? (any HTTP answer counts). Only then try to renew the login.
      try { await fetchWithTimeout(CFG.url.replace(/\/+$/, '') + '/auth/v1/health', { headers: { apikey: CFG.key } }); } catch { return false; }
      // the login library waits 60 s after a failed renewal before it tries again; the internet is back, so try now
      try { sb.auth.lastRefreshFailure = null; } catch {}
      const { data, error } = await sb.auth.refreshSession();
      if (error || !data.session) {
        if (error && !isNetErr(error)) { S.offlineBoot = false; clearInterval(bootOffline.t); logout(true); toast('Please log in again', true); }
        return false;
      }
      S.offlineBoot = false; clearInterval(bootOffline.t); online = true;
      const me = await api('/me');
      Object.assign(S, { user: me.user, settings: me.settings, types: me.types, allowedTypes: me.allowedTypes, profitOk: me.profit_ok, reportsOk: me.reports_ok, permList: me.permList, permPresets: me.permPresets });
      await refreshLists().catch(() => {});
      setSync(true); syncBar(); flushQueue();
      if (!startRealtime.started) { startRealtime.started = true; startRealtime(); }
      prefetchOffline();
      toast('Back online ✔');
      return true;
    } catch { return false; } finally { resuming = null; }
  })();
  return resuming;
}
async function refreshLists() { [S.items, S.parties] = await Promise.all([api('/items'), api('/parties')]); }
async function logout(silent) {
  if (Q.list().length && !silent && !(await confirmBox(`${Q.list().length} offline entries have not uploaded yet. If you log out they stay on this device and upload after the next login. Log out?`))) return;
  try { await sb.auth.signOut(); } catch {}
  S.user = null; window.onhashchange = null;
  store.set('sl_cache', null);
  renderLogin();
}

function authLogo() { return `<div class="lg"><img src="icon.svg" alt=""><div><h1>ShopLedger</h1><div class="muted small">Billing · Stock · Udhaar</div></div></div>`; }
function renderConnect(msg, expired, showForm) {
  const c = CFG || {};
  const canScan = !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
  $('#root').innerHTML = `<div class="auth"><div class="card">
    ${authLogo()}
    ${msg ? `<p class="neg small" style="font-weight:600">${esc(msg)}</p>` : ''}
    ${expired && expired.c ? `<p class="small">To renew, contact: <b>${esc(expired.c)}</b></p>` : ''}
    <div id="choices" style="${showForm ? 'display:none' : ''}">
      <p class="small muted" style="margin-top:0">Joining a shop that already uses ShopLedger? On the main device open <b>Settings → Add a phone or computer</b>.</p>
      ${canScan ? '<button class="btn a big" style="width:100%;margin-bottom:10px" id="scan">📷 Scan QR code</button>' : ''}
      <button class="btn ${canScan ? 'o' : 'a'} big" style="width:100%;margin-bottom:10px" id="paste">🔗 Paste join code</button>
      <div id="pastebox" style="display:none"><textarea id="jc" rows="3" placeholder="Paste the join code (starts with SLJ1.)" style="width:100%;font-family:monospace;font-size:12px"></textarea><button class="btn big" style="width:100%;margin-top:8px" id="joinbtn">Join shop</button></div>
      <hr style="border:0;border-top:1px solid var(--line);margin:16px 0">
      <button class="btn o" style="width:100%" id="newshop">🏪 Set up a new shop (installer)</button>
    </div>
    <form id="cf" style="${showForm ? '' : 'display:none'}">
      <p class="small muted" style="margin-top:0">For the installer: enter the shop's Supabase details and license key. Do this once on the main device; other devices then join with the QR code.</p>
      <label class="f">Supabase project URL<input name="url" required placeholder="https://xxxx.supabase.co" value="${esc(c.url || '')}" autocapitalize="off"></label>
      <label class="f">Supabase publishable / anon key<input name="key" required placeholder="sb_publishable_... or eyJ..." value="${esc(c.key || '')}" autocapitalize="off"></label>
      <label class="f">License key<textarea name="license" required rows="3" placeholder="Paste the license key" style="font-family:monospace;font-size:12px">${esc(c.license || '')}</textarea></label>
      <button class="btn a big" style="width:100%">Connect</button>
      <button type="button" class="btn o mt" style="width:100%" id="back">← Back</button>
      <details class="mt small"><summary>Database not prepared yet?</summary><p class="muted">In Supabase open <b>SQL Editor → New query</b>, paste the setup script and press <b>Run</b>.</p>
        <button type="button" class="btn o sm" id="cps">Copy setup script</button></details>
    </form>
  </div></div>`;
  $('#scan') && ($('#scan').onclick = () => scanQR(joinWith));
  $('#paste').onclick = () => { $('#pastebox').style.display = ''; $('#jc').focus(); };
  $('#joinbtn').onclick = () => joinWith($('#jc').value);
  $('#newshop').onclick = () => { $('#choices').style.display = 'none'; $('#cf').style.display = ''; };
  $('#back').onclick = () => { $('#choices').style.display = ''; $('#cf').style.display = 'none'; };
  $('#cps').onclick = async () => { try { await navigator.clipboard.writeText(window.SETUP_SQL || ''); toast('Setup script copied. Paste it in Supabase → SQL Editor.'); } catch { toast('Could not copy. Use the setup.sql file from the installer folder.', true); } };
  $('#cf').onsubmit = async e => {
    e.preventDefault();
    const b = formData(e.target);
    b.url = b.url.trim().replace(/\/+$/, ''); b.key = b.key.trim(); b.license = b.license.trim();
    if (!/^https?:\/\//.test(b.url)) return toast('The URL must start with https://', true);
    const lic = await checkLicense(b.license, b.url);
    if (!lic.ok) return toast(lic.why, true);
    try {
      const test = window.supabase.createClient(b.url, b.key, { auth: { persistSession: false }, global: { fetch: fetchWithTimeout } });
      const { error } = await test.rpc('shop_status');
      if (error && isNetErr(error)) return toast('Cannot reach that address. Check the URL and the internet.', true);
      if (error && /Invalid API key|apikey|JWT/i.test(error.message)) return toast('The key is not accepted. Copy the publishable / anon key again.', true);
    } catch (er) { return toast(er.message, true); }
    store.set('sl_cfg', JSON.stringify(b)); store.set('sl_cache', null); store.set('sl_main', '1');
    location.reload();
  };
}
function renderSetup(presets) {
  $('#root').innerHTML = `<div class="auth"><div class="card">
    ${authLogo()}<p class="muted small">New shop. This is done once; everything can be changed later in Settings.</p>
    <form id="sf">
      <label class="f">Business name<input name="company" required placeholder="e.g. Rahman Traders"></label>
      <label class="f">Type of business<select name="preset">${Object.entries(presets).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join('')}</select></label>
      <div class="row"><label class="f">Phone<input name="phone"></label><label class="f">City / Address<input name="address"></label></div>
      <p class="small muted" style="margin:6px 0 10px"><b>Owner login</b></p>
      <label class="f">Your name<input name="name" required></label>
      <div class="row"><label class="f">Username<input name="username" required autocapitalize="off" pattern="[A-Za-z0-9_.]+" title="Letters, numbers, dot or underscore, no spaces"></label><label class="f">Password<input name="password" type="password" required minlength="6"></label></div>
      <label class="f">Installer recovery key (optional)<input name="recovery" autocomplete="off" placeholder="SLR1.... from the installer's License Maker"></label>
      <p class="small muted" style="margin:-4px 0 10px">Lets the installer reset the owner login if it is ever forgotten.</p>
      <button class="btn a big" style="width:100%">Create shop</button>
    </form><button class="btn o mt" style="width:100%" id="chg">Change database</button></div></div>`;
  $('#chg').onclick = () => renderConnect();
  $('#sf').onsubmit = async e => {
    e.preventDefault();
    const b = formData(e.target);
    if (b.recovery) { const rk = await checkRecoveryKey(b.recovery, CFG.url); if (!rk.ok) return toast(rk.why, true); b.recovery_key = { r: rk.r, h: rk.h, x: rk.x }; }
    delete b.recovery;
    const { error } = await sb.rpc('setup_shop', { b });
    if (error) return toast((/^HTTP\d+\|(.*)$/s.exec(error.message) || [0, error.message])[1], true);
    const r = await sb.auth.signInWithPassword({ email: loginEmail(b.username), password: b.password });
    if (r.error) return toast(r.error.message, true);
    store.set('sl_main', '1');
    location.hash = '#/profile?first=1'; boot();
  };
}
// ---------- forgot login ----------
const SUPPORT = { name: 'ShopLedger support', phone: '0313 5940036', wa: '03135940036' };
// ---------- app updates from the publisher's GitHub ----------
const APP_VERSION = '3.3.10';
// web version (iPhone home-screen / browser): served over https, not inside the Android app
const WEBAPP = location.protocol === 'https:' && !BRIDGE;
const IOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
if (WEBAPP && 'serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
// the publisher's update feed (latest.json in the shopledger-releases repository)
const UPDATE_FEED = 'https://raw.githubusercontent.com/analyist/shopledger-releases/main/latest.json';
let UPD = null, updLater = '';
async function readFeed() {
  if (BRIDGE && BRIDGE.updateFeed) {
    const id = uuid();
    const txt = await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('timeout')), 20000);
      const prev = window.__slUpdFeed;
      window.__slUpdFeed = (rid, json) => { if (rid !== id) return prev && prev(rid, json); clearTimeout(t); const o = JSON.parse(json); o.error ? rej(new Error(o.error)) : res(o.text); };
      BRIDGE.updateFeed(id, UPDATE_FEED + '?t=' + Date.now());
    });
    return JSON.parse(txt);
  }
  const r = await fetchWithTimeout(UPDATE_FEED + '?t=' + Date.now(), { cache: 'no-store' });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return r.json();
}
const myVersion = () => (BRIDGE && BRIDGE.appVersion && BRIDGE.appVersion()) || APP_VERSION;
async function checkUpdate(manual) {
  if (WEBAPP) { if (manual) toast(`Web version ${APP_VERSION}: it updates by itself whenever it opens with internet ✔`); return; }
  if (UPDATE_FEED.includes('__GH_' + 'USER__')) { if (manual) toast('Update checking is not set up in this build', true); return; }
  if (!online) { if (manual) toast('No internet', true); return; }
  let f;
  try { f = await readFeed(); } catch (e) { if (manual) toast('Could not check for updates: ' + e.message, true); return; }
  const plat = BRIDGE ? f.android : f.windows;
  if (!f || !f.version || !plat || !plat.url) { if (manual) toast('No update information found', true); return; }
  // server first, then app: never offer an app newer than this shop's server can handle
  if (f.min_server && verNum(S.serverVersion === 'old' ? '0' : S.serverVersion) < verNum(f.min_server)) {
    if (manual) toast(`Version ${f.version} is ready, but this shop's server must be updated first. Contact ${SUPPORT.name}.`, true);
    return;
  }
  if (verNum(f.version) <= verNum(myVersion())) { UPD = null; showUpdateBar(); if (manual) toast(`You have the latest version (${myVersion()}) ✔`); return; }
  UPD = { ...f, plat, required: !!(f.min_app && verNum(myVersion()) < verNum(f.min_app)) };
  if (UPD.required) return requiredUpdate();
  if (manual) updLater = '';
  showUpdateBar();
}
function homeScreenHint() {
  if (!WEBAPP || !IOS || navigator.standalone || store.get('sl_a2hs_hide') === '1' || document.querySelector('.a2hs')) return;
  const bar = document.createElement('div'); bar.className = 'updbar a2hs';
  bar.innerHTML = `📲 Install ShopLedger on this iPhone: tap <b>Share</b> <span style="font-size:16px">⬆️</span> at the bottom of Safari, then <b>Add to Home Screen</b>. <button type="button" class="btn sm o" data-x>OK</button>`;
  $('[data-x]', bar).onclick = () => { store.set('sl_a2hs_hide', '1'); bar.remove(); };
  document.body.prepend(bar);
}
function showUpdateBar() {
  document.querySelector('.updbar') && document.querySelector('.updbar').remove();
  if (!UPD || updLater === UPD.version) return;
  const bar = document.createElement('div'); bar.className = 'updbar';
  bar.innerHTML = `⬆️ New version <b>${esc(UPD.version)}</b> is available${UPD.notes ? ` – ${esc(UPD.notes)}` : ''}. <button type="button" class="btn sm" data-u>Update now</button> <button type="button" class="btn sm o" data-l>Later</button>`;
  $('[data-u]', bar).onclick = () => startUpdate();
  $('[data-l]', bar).onclick = () => { updLater = UPD.version; bar.remove(); };
  document.body.prepend(bar);
}
function requiredUpdate() {
  modal('Please update ShopLedger', `<p>This version of ShopLedger is too old to keep working with your shop's server. Update to <b>${esc(UPD.version)}</b> to continue. Your data is safe.</p>
    <div class="actions mt"><button class="btn" data-u>Update now</button><button class="btn o" data-w>WhatsApp ${SUPPORT.phone}</button></div>`, (el) => {
    $('[data-u]', el).onclick = () => startUpdate();
    $('[data-w]', el).onclick = () => whatsapp(SUPPORT.wa, `Assalam o Alaikum, ShopLedger at ${S.settings.company_name || 'my shop'} needs the update to ${UPD.version}.`);
  }, { locked: true });
}
function startUpdate() {
  if (!UPD) return;
  const manualLink = () => BRIDGE ? BRIDGE.openUrl(UPD.plat.url) : window.open(UPD.plat.url, '_blank');
  if (BRIDGE && BRIDGE.installUpdate) {
    modal('Updating ShopLedger', `<p id="updmsg">Downloading version ${esc(UPD.version)}… <b id="updpct">0%</b></p><p class="small muted">Keep this screen open. Your data is safe.</p>
      <div class="actions mt"><button class="btn o" data-c>Close</button></div>`, (el, close) => {
      $('[data-c]', el).onclick = close;
      const id = uuid(), prev = window.__slUpd;
      window.__slUpd = (rid, json) => {
        if (rid !== id) return prev && prev(rid, json);
        const o = JSON.parse(json), msg = $('#updmsg', el);
        if (!msg) return;
        if (o.pct !== undefined) { const p = $('#updpct', el); if (p) p.textContent = o.pct >= 0 ? o.pct + '%' : '…'; }
        if (o.permission) msg.innerHTML = 'Android needs your permission once: turn on <b>Allow from this source</b> for ShopLedger, come back, then tap <b>Update now</b> again.';
        if (o.done) msg.innerHTML = 'Downloaded ✔. Android\'s install screen is open: tap <b>Update</b> (or <b>Install</b>). ShopLedger restarts with the new version.';
        if (o.error) { msg.innerHTML = `Could not update: ${esc(o.error)}<br><button type="button" class="btn sm mt" id="updman">Download manually</button>`; $('#updman', el).onclick = manualLink; }
      };
      BRIDGE.installUpdate(id, UPD.plat.url, UPD.plat.sha256 || '');
    });
    return;
  }
  // desktop: the ShopLedger Updater (installed with the app) downloads, checks and installs it
  const a = document.createElement('a'); a.href = 'shopledger-update:go'; a.style.display = 'none'; document.body.appendChild(a); a.click(); a.remove();
  modal('Updating ShopLedger', `<ol style="padding-left:18px;margin:0">
      <li>The browser asks to open <b>ShopLedger Updater</b>: click <b>Open</b>.</li>
      <li>Windows asks "Do you want to allow this app to make changes?": click <b>Yes</b>.</li>
      <li>Wait about a minute. A new ShopLedger window opens with version ${esc(UPD.version)}. Then close this old window.</li></ol>
    <p class="small muted">Your data is safe: it is kept in your shop's cloud, not in the program.</p>
    <div class="actions mt"><button class="btn o" data-m>Nothing happened? Download manually</button><button class="btn o" data-c>Close</button></div>`, (el, close) => {
    $('[data-c]', el).onclick = close;
    $('[data-m]', el).onclick = manualLink;
  });
}
setInterval(() => { if (S.user && !S.offlineBoot) checkUpdate(); }, 6 * 3600000);

// this app needs at least this server (setup.sql) version
const SERVER_NEED = '3.3.10';
const verNum = v => String(v || '0').split('.').reduce((a, x) => a * 1000 + (parseInt(x) || 0), 0);
function serverCheck(v) {
  S.serverVersion = v || 'old';
  document.querySelector('.srvbar') && document.querySelector('.srvbar').remove();
  if (verNum(v) >= verNum(SERVER_NEED)) return;
  const bar = document.createElement('div'); bar.className = 'srvbar';
  bar.innerHTML = `⚠️ Server update needed (server ${esc(v || 'old')}, app needs ${SERVER_NEED}). Some new features may not work. Contact ${SUPPORT.name}: <a href="#" class="srvwa">WhatsApp ${SUPPORT.phone}</a> <button type="button" aria-label="Hide">✕</button>`;
  bar.querySelector('button').onclick = () => bar.remove();
  bar.querySelector('.srvwa').onclick = e => { e.preventDefault(); whatsapp(SUPPORT.wa, `Assalam o Alaikum, ShopLedger at ${S.settings.company_name || 'my shop'} says server update needed (server ${v || 'old'}, app ${SERVER_NEED}).`); };
  document.body.prepend(bar);
}
async function forgotLogin() {
  const shopId = projectRef(CFG.url);
  let hasCode = true;
  try { const { data } = await sb.rpc('shop_status'); hasCode = !!(data && data.recovery); } catch {}
  modal('Forgot your login?', `
    <p class="small"><b>Salesman / staff:</b> ask the shop owner. In <b>Settings → Users & access</b> they can see your username and set you a new password.</p>
    <div class="card" style="background:#f6f9fc;margin:10px 0"><p class="small" style="margin-top:0"><b>Owner (main computer):</b> contact ShopLedger support on WhatsApp and send your Shop ID. You will get a recovery code.</p>
      <div style="font-size:20px;font-weight:800;margin:4px 0">📞 ${SUPPORT.phone}</div>
      <div class="small">Shop ID: <b style="user-select:all">${esc(shopId)}</b></div>
      <div class="actions"><button type="button" class="btn g" id="wa">💬 WhatsApp support</button></div></div>
    ${hasCode ? `<form id="rcf"><p class="small" style="margin:6px 0"><b>Got the recovery code?</b></p>
      <div class="row"><label class="f">Recovery code<input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="off" required placeholder="6 digits"></label>
      <label class="f">New password<input name="password" type="password" minlength="6" required autocomplete="new-password"></label></div>
      <div class="actions"><button class="btn a">Reset owner password</button><button type="button" class="btn o" data-c>Close</button></div></form>`
    : `<p class="small muted">Recovery by code is not switched on for this shop yet, so support will reset it for you directly.</p><div class="actions"><button type="button" class="btn o" data-c>Close</button></div>`}`, (el, close) => {
    $$('[data-c]', el).forEach(b => b.onclick = close);
    $('#wa', el).onclick = () => whatsapp(SUPPORT.wa, `Assalam o Alaikum, I forgot the ShopLedger owner login of my shop.\nShop ID: ${shopId}${S.license && S.license.n ? '\nShop: ' + S.license.n : ''}\nPlease send me the recovery code.`);
    $('#rcf', el) && ($('#rcf', el).onsubmit = async ev => {
      ev.preventDefault();
      const b = formData(ev.target);
      const { data, error } = await sb.rpc('recover_owner', { b });
      if (error) return toast(isNetErr(error) ? 'No internet. Connect and try again.' : (/^HTTP\d+\|([\s\S]*)$/.exec(error.message) || [0, error.message])[1], true);
      if (!data.ok) return toast(data.error, true);
      close();
      modal('Password reset ✔', `<p>Your owner login is now:</p><p style="font-size:18px">Username: <b>${esc(data.username)}</b><br>Password: the new one you just typed</p>
        <p class="small muted">Write it down somewhere safe.</p><div class="actions"><button class="btn a" data-c>Log in</button></div>`, (el2, close2) => {
        $('[data-c]', el2).onclick = () => { close2(); const u = $('#lf [name=username]'); if (u) { u.value = data.username; $('#lf [name=password]').focus(); } };
      });
    });
  });
}
function renderLogin(msg) {
  const lic = S.license;
  $('#root').innerHTML = `<div class="auth"><div class="card">
    ${authLogo()}<p class="muted small">Log in to continue</p>${msg ? `<p class="neg small">${esc(msg)}</p>` : ''}
    <form id="lf"><label class="f">Username<input name="username" required autocapitalize="off" autocomplete="username"></label>
    <label class="f">Password<input name="password" type="password" required autocomplete="current-password"></label>
    <button class="btn a big" style="width:100%">Log in</button></form>
    <div class="small muted mt" style="text-align:center"><a href="#" id="fp">Forgot your username or password?</a></div>
    <div class="small muted mt" style="text-align:center">${lic ? `Licensed to ${esc(lic.n || '')}${lic.e ? ' · valid till ' + fmtDate(lic.e) : ''} · ` : ''}<a href="#" id="chg">Join a different shop</a></div></div></div>`;
  $('#chg').onclick = e => { e.preventDefault(); renderConnect(); };
  $('#fp').onclick = e => { e.preventDefault(); forgotLogin(); };
  $('#lf').onsubmit = async e => {
    e.preventDefault();
    const b = formData(e.target);
    const { error } = await sb.auth.signInWithPassword({ email: loginEmail(b.username), password: b.password });
    if (error) return toast(isNetErr(error) ? 'No internet. Logging in needs a connection the first time.' : 'Wrong username or password', true);
    boot();
  };
}

// ---------- shell & routing ----------
const ACTIONS = [['sale', '🧾', 'Sale', 'c1'], ['payment_in', '💵', 'Payment In', 'c2'], ['purchase', '📦', 'Purchase', 'c3'], ['payment_out', '💸', 'Payment Out', 'c4'],
  ['expense', '🧮', 'Expense', 'c6'], ['estimate', '📝', 'Estimate', 'c5'], ['sale_order', '📋', 'Sale Order', 'c7'], ['sale_return', '↩️', 'Sale Return', 'c8'], ['purchase_return', '↪️', 'Purchase Return', 'c8']];
function navLinks() {
  const L = (h, i, t) => `<a href="${h}"><span class="i">${i}</span>${t}</a>`;
  let h = L('#/', '🏠', 'Home');
  const sale = [canType('sale') && L('#/quick', '⚡', 'Quick Sale'), (canType('sale') || canType('sale_return')) && L('#/list/sales', '🧾', 'Sale Invoices'),
    canType('estimate') && L('#/list/estimates', '📝', 'Estimates & Orders'), canType('payment_in') && L('#/new/payment_in', '💵', 'Payment In')].filter(Boolean);
  if (sale.length) h += '<div class="grp">Sale</div>' + sale.join('');
  const pur = [canType('purchase') && L('#/list/purchases', '📦', 'Purchase Bills'), canType('payment_out') && L('#/new/payment_out', '💸', 'Payment Out'),
    canType('expense') && L('#/list/expenses', '🧮', 'Expenses')].filter(Boolean);
  if (pur.length) h += '<div class="grp">Purchase</div>' + pur.join('');
  h += '<div class="grp">Records</div>' + L('#/parties', '👥', 'Parties') + L('#/items', '🏷️', 'Items & Stock');
  if (can('items_edit')) h += L('#/fix', '🛠️', 'Stock & Cost to Fix');
  if (canType('payment_in') || canType('payment_out')) h += L('#/list/payments', '🔁', 'All Payments');
  if (!can('view_all')) h += L('#/list/mine', '📄', 'My Entries');
  if (can('reports')) h += L('#/reports', S.reportsOk ? '📊' : '🔒', 'Reports');
  h += '<div class="grp">More</div>' + L('#/device', '🖨️', 'Printer & This Device');
  if (can('settings')) h += L('#/profile', '🏪', 'Business Profile') + L('#/settings', '⚙️', 'Settings');
  return h;
}
function renderShell() {
  const role = isAdmin() ? 'Owner' : can('settings') ? 'Manager' : 'Staff';
  $('#root').innerHTML = `<div class="app">
    <aside class="side" id="side">
      <div class="logo"><img src="icon.svg" alt=""><div><b>${esc(S.settings.company_name || 'ShopLedger')}</b><small>ShopLedger · <span id="sync" class="sync on">● Live</span> <span class="qb"></span></small></div></div>
      <div class="addbtns">${canType('sale') ? '<a class="s" href="#/new/sale">＋ Add Sale</a>' : ''}${canType('purchase') ? '<a class="p" href="#/new/purchase">＋ Add Purchase</a>' : ''}</div>
      <nav>${navLinks()}</nav>
      <div class="who"><b>${esc(S.user.name)}</b> · ${role}<br><button id="lo">Log out</button></div></aside>
    <div class="overlay" id="ov"></div>
    <div class="main"><div class="top"><button id="mb" aria-label="Menu">☰</button><div class="t">${esc(S.settings.company_name || '')} <span id="sync2" class="sync on">●</span></div><span class="qb"></span></div>
    <div class="page" id="page"></div>
    <nav class="bnav"><a href="#/" data-b="home"><span class="i">🏠</span>Home</a><a href="#/list/${can('view_all') ? 'sales' : 'mine'}" data-b="bills"><span class="i">🧾</span>Bills</a>
      <a href="#" class="fab" id="fab" aria-label="Add"><span>＋</span></a>
      <a href="#/parties" data-b="parties"><span class="i">👥</span>Parties</a><a href="#/items" data-b="items"><span class="i">🏷️</span>Items</a></nav></div></div>`;
  $('#lo').onclick = () => logout();
  $('#chs') && ($('#chs').onclick = () => BRIDGE.changeServer());
  const toggle = open => { $('#side').classList.toggle('open', open); $('#ov').classList.toggle('open', open); };
  $('#mb').onclick = () => toggle(true); $('#ov').onclick = () => toggle(false);
  $('#side').addEventListener('click', e => { if (e.target.closest('a')) toggle(false); });
  $('#fab').onclick = e => { e.preventDefault(); actionSheet(); };
}
function actionSheet() {
  const bg = document.createElement('div'); bg.className = 'sheet-bg';
  const list = ACTIONS.filter(([t]) => canType(t));
  bg.innerHTML = `<div class="sheet"><h4>Create new</h4><div class="quick">${list.map(([t, i, l, c]) => `<a href="#/new/${t}"><div class="ic ${c}">${i}</div>${l}</a>`).join('')}
    ${can('items_edit') ? '<a href="#/items?add=1"><div class="ic c3">🏷️</div>Add Item</a>' : ''}<a href="#/parties?add=1"><div class="ic c2">👤</div>Add Party</a></div></div>`;
  bg.addEventListener('click', e => { if (e.target === bg || e.target.closest('a')) bg.remove(); });
  window.addEventListener('hashchange', () => bg.remove(), { once: true });
  document.body.appendChild(bg);
}
function setActive() {
  const h = (location.hash || '#/').split('?')[0];
  $$('#side nav a').forEach(a => a.classList.toggle('on', a.getAttribute('href').split('?')[0] === h || (h.startsWith('#/reports') && a.getAttribute('href').startsWith('#/reports'))));
  const key = h === '#/' || h === '#' ? 'home' : /^#\/(list|view|edit|new)/.test(h) ? 'bills' : /^#\/part/.test(h) ? 'parties' : /^#\/(items|fix)/.test(h) ? 'items' : '';
  $$('.bnav a[data-b]').forEach(a => a.classList.toggle('on', a.dataset.b === key));
}
// Live updates: pages with search boxes or filters refresh only their results (search, dates and scroll stay put),
// and only when something actually changed. Other pages are redrawn as before.
function softRefresh() {
  const page = $('#page'); if (!page) return;
  if (page._refresh) return Promise.resolve(page._refresh()).catch(() => {});
  route(true);
}
function route(silent) {
  const h = (location.hash || '#/').slice(1);
  const [pathPart, qs] = h.split('?');
  const parts = pathPart.split('/').filter(Boolean);
  const q = Object.fromEntries(new URLSearchParams(qs || ''));
  setActive();
  const page = $('#page'); if (!page) return;
  if (!silent) { page._refresh = null; document.body.classList.remove('billmode'); }
  if (!silent) { window.scrollTo(0, 0); page.innerHTML = '<div class="empty">Loading…</div>'; }
  const [a, b] = parts;
  const go = (fn => Promise.resolve(fn()).catch(e => { page.innerHTML = `<div class="card empty">${esc(e.message)}</div>`; }));
  if (!a) return go(() => pageDashboard(page));
  if (a === 'new') return go(() => pageTxnForm(page, b, null, q));
  if (a === 'quick') return go(() => pageQuick(page));
  if (a === 'edit') return go(() => pageTxnForm(page, null, b, q));
  if (a === 'view') return go(() => pageView(page, b, q));
  if (a === 'list') return go(() => pageList(page, b, q));
  if (a === 'items') return go(() => pageItems(page));
  if (a === 'fix') return go(() => pageFix(page));
  if (a === 'parties') return go(() => pageParties(page, q));
  if (a === 'party') return go(() => pageParty(page, b, q));
  if (a === 'reports') return go(() => pageReports(page, b || 'home', q));
  if (a === 'device') return go(() => pageDevice(page));
  if (a === 'profile') return go(() => pageProfile(page, q));
  if (a === 'settings') return go(() => pageSettings(page));
  page.innerHTML = '<div class="empty">Page not found</div>';
}

// ---------- dashboard ----------
const TX_ICON = { sale: ['🧾', 'c1'], sale_return: ['↩️', 'c8'], purchase: ['📦', 'c3'], purchase_return: ['↪️', 'c8'], payment_in: ['💵', 'c2'], payment_out: ['💸', 'c4'],
  expense: ['🧮', 'c6'], estimate: ['📝', 'c5'], sale_order: ['📋', 'c7'] };
function txList(rows, opts = {}) {
  if (!rows.length) return '<div class="empty">Nothing yet. Tap ＋ to make your first entry.</div>';
  return `<div class="txl">${rows.map(r => {
    const [i, c] = TX_ICON[r.type] || ['📄', 'c8'];
    const due = ['sale', 'purchase'].includes(r.type) && r.paid !== undefined && r.total - r.paid > 0;
    return `<a href="#/view/${r.id}"><div class="av ${c}">${i}</div><div class="mid"><b>${esc(r.party_name || r.category || r.label)}</b><small>${esc(r.label)} ${esc(r.number)} · ${fmtDate(r.date)}${opts.user && r.user_name ? ' · by ' + esc(r.user_name) : ''}</small></div>
      <div class="amt">${money(r.total)}${due ? `<small class="neg">Due ${money(r.total - r.paid)}</small>` : ''}</div></a>`;
  }).join('')}</div>`;
}
function weekChart(week) {
  const max = Math.max(1, ...week.map(w => w.total));
  const short = n => n >= 1e5 ? r2(n / 1e5) + 'L' : n >= 1e3 ? r2(n / 1e3) + 'k' : num(n);
  const dn = d => ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][new Date(d + 'T12:00:00').getDay()];
  return `<div class="chart">${week.map((w, i) => `<div class="b ${i === week.length - 1 ? 'today' : ''}" title="${fmtDate(w.date)}: ${money(w.total)}"><span class="n">${w.total ? short(w.total) : ''}</span><div class="bar" style="height:${Math.round(w.total / max * 100)}%"></div><span class="d">${dn(w.date)}</span></div>`).join('')}</div>`;
}
async function pageDashboard(page) {
  const d = await api('/dashboard');
  const mine = !can('view_all');
  const quick = ACTIONS.filter(([t]) => canType(t)).slice(0, 8);
  const hr = new Date().getHours();
  const lockCard = label => `<div class="stat lock" data-unlock><div class="l">🔒 ${label}</div><div class="v" style="color:#9aa8b8">••••••</div><div class="small muted">Tap to enter code</div></div>`;
  const profitCard = (label, v) => d.profit_locked ? lockCard(label) : `<div class="stat ${v >= 0 ? 'g' : 'r'}"><div class="l">📈 ${label}</div><div class="v">${money(v)}</div></div>`;
  let html = `<div class="ph"><div style="flex:1"><h1>${hr < 12 ? 'Good morning' : hr < 17 ? 'Good afternoon' : 'Good evening'}, ${esc(S.user.name.split(' ')[0])}</h1><div class="sub">${new Date().toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })}</div></div>
    ${can('reports') && S.reportsOk && S.settings.profit_code_set ? '<button class="btn o sm" id="lockp">🔒 Lock reports</button>' : ''}</div>`;
  if (d.fix_count) html += `<a class="alert" href="#/fix">🛠️ <span><b>${d.fix_count} item${d.fix_count > 1 ? 's' : ''}</b> sold without stock or cost. Add the purchase price and stock when you can.</span><span class="go">Fix ›</span></a>`;
  if (can('reports')) html += d.profit_locked
    ? `<div class="hero"><a class="rcv" href="javascript:void(0)" data-unlock><div class="l">🔒 You'll receive</div><div class="v">••••••</div><div class="s">Tap to enter code</div></a>
    <a class="pay" href="javascript:void(0)" data-unlock><div class="l">🔒 You'll pay</div><div class="v">••••••</div><div class="s">Tap to enter code</div></a></div>`
    : `<div class="hero"><a class="rcv" href="#/parties?tab=receive"><div class="l">You'll receive</div><div class="v">${money(d.receivable)}</div><div class="s">Udhaar from customers ›</div></a>
    <a class="pay" href="#/parties?tab=pay"><div class="l">You'll pay</div><div class="v">${money(d.payable)}</div><div class="s">To suppliers ›</div></a></div>`;
  html += `<div class="quick">${canType('sale') ? '<a href="#/quick" class="qs"><div class="ic c1">⚡</div>Quick Sale</a>' : ''}${quick.map(([t, i, l, c]) => `<a href="#/new/${t}"><div class="ic ${c}">${i}</div>${l}</a>`).join('')}</div>
    <div class="row" style="align-items:stretch">
      <div class="card" style="flex:2;min-width:280px"><h3>📊 ${mine ? 'My sales' : 'Sales'} - last 7 days</h3>
        ${d.sales_locked ? `<div class="stat lock" data-unlock style="margin-bottom:4px"><div class="l">🔒 Sales are locked</div><div class="v" style="color:#9aa8b8">••••••</div><div class="small muted">Tap to enter code</div></div>`
          : `<div class="row" style="gap:20px;margin-bottom:4px"><div style="flex:0 0 auto;min-width:0"><div class="muted small">Today</div><div style="font-size:22px;font-weight:800;color:var(--green)">${money(d.today_sales)}</div><div class="small muted">${d.today_bills} bills · received ${money(d.today_received)}</div>${d.today_quick && d.today_quick.count ? `<div class="small muted">⚡ incl. ${d.today_quick.count} quick sale${d.today_quick.count > 1 ? 's' : ''} · ${money(d.today_quick.total)}</div>` : ''}</div>
        <div style="flex:0 0 auto;min-width:0"><div class="muted small">This month</div><div style="font-size:22px;font-weight:800">${money(d.month_sales)}</div></div></div>
        ${weekChart(d.week || [])}`}</div>
`;
  let side = '';
  if (can('reports')) side += `${profitCard("Today's profit", d.today_profit)}${profitCard('Month profit', d.month_profit)}
      <div class="stat"><div class="l">🧮 Month expenses</div><div class="v">${money(d.month_expenses)}</div></div>`;
  if (d.stock_value !== undefined) side += `<div class="stat"><div class="l">📦 Stock value</div><div class="v">${money(d.stock_value)}</div></div>`;
  if (side) html += `<div style="flex:1;min-width:240px"><div class="stats" style="grid-template-columns:1fr 1fr">${side}</div></div>`;
  html += `</div><div class="row" style="align-items:flex-start">
    <div class="card" style="flex:2;min-width:280px"><h3>🕘 ${mine ? 'My recent entries' : 'Recent entries'}<a class="more" href="#/list/${mine ? 'mine' : 'sales'}">See all ›</a></h3>${txList(d.recent, { user: !mine })}</div><div style="flex:1;min-width:240px">`;
  if (can('reports')) html += `<div class="card"><h3>💰 Cash & bank</h3>${d.cash.length ? `<table>${d.cash.map(c => `<tr><td>${esc(c.mode)}</td><td class="n ${c.balance < 0 ? 'neg' : ''}"><b>${money(c.balance + (c.mode === 'Cash' ? Number(S.settings.opening_cash || 0) : 0))}</b></td></tr>`).join('')}</table>` : '<div class="muted small">No entries yet</div>'}</div>
      <div class="card"><h3>👥 Top udhaar${d.profit_locked ? '' : '<a class="more" href="#/parties?tab=receive">All ›</a>'}</h3>${d.profit_locked ? `<div class="stat lock" data-unlock><div class="l">🔒 Udhaar list</div><div class="v" style="color:#9aa8b8">••••••</div><div class="small muted">Tap to enter code</div></div>` : d.top_debtors.length ? `<table>${d.top_debtors.map(p => `<tr class="click" onclick="location.hash='#/party/${p.id}'"><td>${esc(p.name)}</td><td class="n pos"><b>${money(p.balance)}</b></td></tr>`).join('')}</table>` : '<div class="muted small">Nobody owes you right now</div>'}</div>`;
  if (d.low_stock) html += `<div class="card"><h3>⚠️ Low stock</h3>${d.low_stock.length ? `<table>${d.low_stock.map(i => `<tr><td>${esc(i.name)}</td><td class="n"><span class="badge r">${num(i.stock)} ${esc(i.unit || '')}</span></td></tr>`).join('')}</table>` : '<div class="muted small">All items above minimum</div>'}</div>`;
  html += `</div></div>`;
  page.innerHTML = html;
  $$('[data-unlock]', page).forEach(el => el.onclick = () => unlockProfit());
  $('#lockp') && ($('#lockp').onclick = async () => { await api('/profit/lock', { method: 'POST' }); S.profitOk = false; S.reportsOk = false; renderShell(); route(); });
}
function setUnlocked() {
  S.profitOk = true; S.reportsOk = true;
  clearTimeout(S.profitTimer);
  S.profitTimer = setTimeout(() => { S.profitOk = false; S.reportsOk = !S.settings.profit_code_set && can('reports'); if (S.user) { renderShell(); route(true); } }, 15 * 60000);
}
function unlockProfit(after) {
  if (!S.settings.profit_code_set && !isAdmin()) return toast('The owner has not set a reports code yet', true);
  modal('Enter reports code', `<form><p class="small muted" style="margin-top:0">Reports and profit are protected. They stay open on this device for 15 minutes.</p>
    <label class="f">Code<input name="code" type="password" inputmode="numeric" autocomplete="off" required></label>
    <div class="actions"><button class="btn">Unlock</button><button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
    $('[data-c]', el).onclick = close;
    $('form', el).onsubmit = async e => {
      e.preventDefault();
      try { await api('/profit/unlock', { method: 'POST', body: formData(e.target) }); setUnlocked(); close(); toast('Unlocked for 15 minutes'); renderShell(); after ? after() : route(); } catch (er) { fail(er); }
    };
  });
}
function lockScreen(page, what) {
  page.innerHTML = `<div class="lockbox"><div class="lk">🔒</div><h2 style="margin:0 0 4px">${esc(what)} locked</h2><div class="muted small">Enter the reports code to open. It stays open on this device for 15 minutes.</div>
    <form id="lkf"><input name="code" type="password" inputmode="numeric" autocomplete="off" required placeholder="••••" autofocus><button class="btn big" style="width:100%">Unlock</button></form></div>`;
  $('#lkf').onsubmit = async e => {
    e.preventDefault();
    try { await api('/profit/unlock', { method: 'POST', body: formData(e.target) }); setUnlocked(); toast('Unlocked for 15 minutes'); renderShell(); route(); } catch (er) { fail(er); $('#lkf input').value = ''; }
  };
}
function txnTable(rows, opts = {}) {
  if (!rows.length) return '<div class="empty">No entries</div>';
  return `<div class="tw"><table><thead><tr><th>Date</th><th>No.</th><th class="hide-m">Type</th><th>Party / Detail</th>${opts.user ? '<th class="hide-m">By</th>' : ''}<th class="n">Amount</th>${opts.balance ? '<th class="n">Balance</th>' : ''}</tr></thead><tbody>
    ${rows.map(r => `<tr class="click" onclick="location.hash='#/view/${r.id}'"><td style="white-space:nowrap">${fmtDate(r.date).slice(0,5)}<span class="hide-m">${fmtDate(r.date).slice(5)}</span></td><td style="white-space:nowrap">${esc(r.number)}</td><td class="hide-m"><span class="badge">${esc(r.label)}</span>${r.status === 'converted' ? ' <span class="badge g">Converted</span>' : ''}</td>
    <td>${esc(r.party_name || r.category || '')}</td>${opts.user ? `<td class="hide-m small muted">${esc(r.user_name || '')}</td>` : ''}<td class="n">${money(r.total)}</td>
    ${opts.balance ? `<td class="n">${LINE_TYPES.includes(r.type) && !['estimate', 'sale_order'].includes(r.type) && r.total - r.paid > 0 ? `<span class="badge a">${money(r.total - r.paid)}</span>` : ''}</td>` : ''}</tr>`).join('')}
  </tbody></table></div>`;
}

// ---------- suggestion (search-as-you-type) ----------
function suggest(input, source, render, onPick, extra) {
  const wrap = input.parentElement; wrap.classList.add('suggest');
  let list = null, hits = [], hl = 0;
  const close = () => { if (list) { list.remove(); list = null; } };
  const show = () => {
    const q = input.value.trim().toLowerCase();
    hits = source(q).slice(0, 30);
    const ex = extra ? extra(input.value.trim()) : null;
    close();
    if (!hits.length && !ex) return;
    list = document.createElement('div'); list.className = 'list';
    list.innerHTML = hits.map((h, i) => `<div data-i="${i}" class="${i === hl ? 'hl' : ''}">${render(h)}</div>`).join('') + (ex ? `<div data-x="1">${ex.html}</div>` : '');
    list.addEventListener('mousedown', e => {
      e.preventDefault();
      const d = e.target.closest('div[data-i],div[data-x]'); if (!d) return;
      if (d.dataset.x) ex.pick(); else onPick(hits[Number(d.dataset.i)]);
      close();
    });
    wrap.appendChild(list);
  };
  input.addEventListener('input', () => { hl = 0; show(); });
  input.addEventListener('focus', show);
  input.addEventListener('blur', () => setTimeout(close, 150));
  input.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); hl = Math.max(0, Math.min(hits.length - 1, hl + (e.key === 'ArrowDown' ? 1 : -1))); show(); }
    if (e.key === 'Enter') { e.preventDefault(); if (hits[hl]) { onPick(hits[hl]); close(); } else if (extra && input.value.trim()) { extra(input.value.trim()).pick(); close(); } }
    if (e.key === 'Escape') close();
  });
}
const partySearch = (kinds, prefer) => q => {
  const r = S.parties.filter(p => (!kinds || kinds.includes(p.kind) || p.kind === 'both') && (!q || p.name.toLowerCase().includes(q) || (p.phone || '').includes(q)));
  // payments: every party is listed, the usual side first (customers for Payment In, suppliers for Payment Out)
  return prefer ? r.sort((a, b) => (b.kind === prefer || b.kind === 'both') - (a.kind === prefer || a.kind === 'both')) : r;
};
const balBadge = b => b > 0 ? `<span class="pos">${money(b)} to receive</span>` : b < 0 ? `<span class="neg">${money(-b)} to pay</span>` : '<span class="muted">Settled</span>';

// tabs inside a popup form: every field stays in the form, so saving collects all tabs
function formTabs(el) {
  const tabs = $$('.mtab', el), panels = $$('.mpanel', el);
  const show = k => { tabs.forEach(t => t.classList.toggle('on', t.dataset.t === k)); panels.forEach(p => p.hidden = p.dataset.t !== k); };
  tabs.forEach(t => t.onclick = () => show(t.dataset.t));
  show(tabs[0] && tabs[0].dataset.t);
  return show;
}
function partyModal(p = {}, onSaved, opts = {}) {
  const s = S.settings, isNew = !p.id, edit = can('parties_edit');
  const kinds = [['customer', 'Customer'], ['supplier', 'Supplier'], ['both', 'Both']];
  modal(isNew ? 'Add party' : 'Edit party', `<form class="mform">
    <div class="row"><label class="f" style="flex:2">Party name *<input name="name" required value="${esc(p.name || '')}" autocomplete="off"></label>
      <label class="f">Phone (WhatsApp)<input name="phone" inputmode="tel" value="${esc(p.phone || '')}"></label></div>
    <div class="row"><label class="f">Type<div class="seg" data-seg="kind">${kinds.map(([v, l]) => `<button type="button" data-v="${v}" class="${(p.kind || 'customer') === v ? 'on' : ''}">${l}</button>`).join('')}</div>
      <input type="hidden" name="kind" value="${esc(p.kind || 'customer')}"></label>
      ${s.wholesale_enabled ? `<label class="f">Default price<select name="price_type"><option value="retail">Retail</option><option value="wholesale" ${p.price_type === 'wholesale' ? 'selected' : ''}>Wholesale</option></select></label>` : ''}</div>
    <div class="mtabs"><button type="button" class="mtab" data-t="addr">Address</button><button type="button" class="mtab" data-t="bal">Credit & Balance</button><button type="button" class="mtab" data-t="more">More details</button></div>
    <div class="mpanel" data-t="addr">
      <label class="f">Address<textarea name="address" rows="2">${esc(p.address || '')}</textarea></label>
      <label class="f">Email<input name="email" type="email" value="${esc(p.email || '')}"></label></div>
    <div class="mpanel" data-t="bal">
      <div class="row">${edit ? `<label class="f">Opening balance<input name="opening_balance" type="number" step="any" value="${p.opening_balance || ''}" placeholder="0"></label>` : ''}
      <label class="f">Credit limit (0 = no limit)<input name="credit_limit" type="number" step="any" value="${p.credit_limit || ''}" placeholder="0"></label></div>
      ${edit ? '<p class="small muted" style="margin-top:-4px">Opening balance: a <b>positive</b> amount means they owe you; a <b>negative</b> amount means you owe them.</p>' : ''}</div>
    <div class="mpanel" data-t="more">
      <label class="f">NTN / Tax no.<input name="tax_no" value="${esc(p.tax_no || '')}"></label>
      <label class="f">Notes<textarea name="notes" rows="2" placeholder="Anything to remember about this party">${esc(p.notes || '')}</textarea></label></div>
    <div class="actions mt">${isNew && !opts.noNew ? '<button type="button" class="btn o" data-sn>Save & New</button>' : ''}<button class="btn">Save</button><button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
    const f = $('form', el), show = formTabs(el);
    $$('[data-seg=kind] button', el).forEach(btn => btn.onclick = () => { $$('[data-seg=kind] button', el).forEach(x => x.classList.toggle('on', x === btn)); f.kind.value = btn.dataset.v; });
    $('[data-c]', el).onclick = close;
    const save = async (again) => {
      if (!f.reportValidity()) return;
      try {
        const b = formData(f);
        let saved;
        if (p.id) { await api('/parties/' + p.id, { method: 'PUT', body: b }); saved = { ...p, ...b }; } else saved = await api('/parties', { method: 'POST', body: b });
        await refreshLists();
        const got = S.parties.find(x => x.id === (saved.id || p.id)) || saved;
        onSaved && onSaved(got);
        if (again) {
          toast(`${b.name} saved. Add the next party.`);
          const keep = f.kind.value; f.reset(); f.kind.value = keep;
          $$('[data-seg=kind] button', el).forEach(x => x.classList.toggle('on', x.dataset.v === keep));
          show('addr'); $('[name=name]', f).focus();
        } else { close(); toast('Party saved'); }
      } catch (er) { fail(er); }
    };
    f.onsubmit = e => { e.preventDefault(); save(false); };
    $('[data-sn]', el) && ($('[data-sn]', el).onclick = () => save(true));
  });
}

// ---------- transaction form ----------
async function pageTxnForm(page, type, editId, q) {
  let F;
  await refreshLists();
  if (editId) {
    const t = await api('/txns/' + editId);
    type = t.type;
    F = { type, number: t.number, party_id: t.party_id, party_name: t.party_name, date: t.date, discount: t.discount, tax_pct: t.tax_pct, paid: t.paid, paidTouched: true,
      payment_mode: t.payment_mode, notes: t.notes, category: t.category, amount: t.total, lines: t.items.map(i => ({ item_id: i.item_id, name: i.name, unit: i.unit, qty: i.qty, rate: i.rate, disc_pct: i.disc_pct })) };
  } else {
    if (!S.types[type]) throw new Error('Unknown entry type');
    F = { type, number: '', party_id: null, party_name: '', date: todayStr(), discount: 0, tax_pct: S.settings.tax_enabled ? Number(S.settings.tax_rate) || 0 : 0, paid: 0, paidTouched: false,
      payment_mode: (S.settings.payment_modes || ['Cash'])[0], notes: '', category: '', amount: '', lines: [] };
    if (q.party) { const p = S.parties.find(x => x.id === q.party); if (p) { F.party_id = p.id; F.party_name = p.name; } }
    if (q.from) {
      const src = await api('/txns/' + q.from);
      Object.assign(F, { party_id: src.party_id, party_name: src.party_name, discount: src.discount, tax_pct: src.tax_pct,
        lines: src.items.map(i => ({ item_id: i.item_id, name: i.name, unit: i.unit, qty: i.qty, rate: i.rate, disc_pct: i.disc_pct })) });
      if (['estimate', 'sale_order'].includes(src.type) && type === 'sale') F.ref_id = src.id;
      F.notes = (type.endsWith('return') ? 'Return against ' : 'From ') + src.number;
    }
  }
  if (!canType(type)) throw new Error('You are not allowed to make this entry');
  const T = S.types[type];
  const title = (editId ? 'Edit ' : 'New ') + T.label;
  if (T.lines) return lineForm(page, F, T, title, editId);
  return simpleForm(page, F, T, title, editId);
}

function partyField(F, kinds, onChange, prefer) {
  const isPayment = ['payment_in', 'payment_out'].includes(F.type);
  return {
    html: `<label class="f">${isPayment ? 'Party (customer or supplier)' : F.type.startsWith('purchase') ? 'Supplier' : 'Customer'} <span id="pbal" class="small" style="float:right"></span>
      <input id="pin" placeholder="${['sale', 'sale_return', 'estimate', 'sale_order'].includes(F.type) ? 'Search party, or leave blank for cash sale' : 'Search party'}" value="${esc(F.party_name)}" autocomplete="off"></label>`,
    mount(el) {
      const inp = $('#pin', el);
      const showBal = () => { const p = S.parties.find(x => x.id === F.party_id); $('#pbal', el).innerHTML = p ? balBadge(p.balance) + (p.credit_limit > 0 && p.balance > p.credit_limit ? ' <span class="badge r">Over limit</span>' : '') : ''; };
      suggest(inp, partySearch(kinds, prefer), p => `<span>${esc(p.name)} <small>${esc(p.phone || '')}</small>${isPayment && p.kind !== 'both' ? ` <small class="muted">· ${p.kind === 'supplier' ? 'supplier' : 'customer'}</small>` : ''}</span><small>${p.balance ? money(Math.abs(p.balance)) + (p.balance > 0 ? ' Dr' : ' Cr') : ''}</small>`,
        p => { F.party_id = p.id; F.party_name = p.name; inp.value = p.name; showBal(); onChange && onChange(p); },
        txt => ({ html: `<b>+ Add new party${txt ? ' "' + esc(txt) + '"' : ''}</b>`, pick: () => partyModal({ name: txt, kind: (kinds && kinds[0] === 'supplier') || prefer === 'supplier' ? 'supplier' : 'customer' }, p => { F.party_id = p.id; F.party_name = p.name; inp.value = p.name; showBal(); onChange && onChange(p); }, { noNew: true }) }));
      inp.addEventListener('input', () => { F.party_id = null; F.party_name = inp.value; showBal(); onChange && onChange(null); });
      showBal();
    },
  };
}

// ---------- quick sale (3.3.9) ----------
// Walk-in customer buys one or two things: scan or search, Enter, done. Saved as a cash sale with its own number
// (QS-1, QS-2 ...) and the time, so stock, cash and profit stay right. No customer, no print unless asked.
async function pageQuick(page) {
  if (!canType('sale')) throw new Error('You are not allowed to make sales');
  if (!(S.items || []).length) await refreshLists().catch(() => {});
  const showStock = can('see_stock');
  let cart = [], todayList = [];
  const total = () => r2(cart.reduce((a, l) => a + r2(l.qty * l.rate), 0));
  page.innerHTML = `<div class="ph qsh"><h1>⚡ Quick Sale</h1><span class="badge" id="qsno">QS-…</span><div style="flex:1"></div>
      <span class="small muted" id="qtoday"></span></div>
    <div class="qsgrid">
      <div class="card qscart">
        <div class="qssearch"><input id="qin" placeholder="Scan barcode or type item name…" autocomplete="off" enterkeyhint="search"></div>
        <div id="qlines"></div>
        <div class="qstotal"><span>Total</span><b id="qtot">${money(0)}</b></div>
        <div class="row2 qscash"><label class="f">Cash given <input id="qgiven" type="number" inputmode="decimal" step="any" placeholder="optional"></label>
          <div class="f"><span>Change to return</span><b id="qchange">-</b></div></div>
        <div class="actions"><button class="btn big" id="qsave" disabled>✔ Save <small>(Enter)</small></button><button class="btn o" id="qprint" disabled>🖨 Save & Print</button><button class="btn o" id="qclear">Clear</button></div>
        <p class="small muted" style="margin:6px 0 0">No customer and no bill printing needed. Each quick sale gets its own number and time, and shows in Reports › Quick Sales by day.${isPhone() ? '' : ' Keys: <b>F2</b> opens this page, <b>Enter</b> on the empty search saves, <b>Esc</b> clears.'}</p>
      </div>
      <div class="card qsrecent"><h3>Today's quick sales</h3><div id="qrecent"><div class="empty">Loading…</div></div></div>
    </div>`;
  const qin = $('#qin', page);
  const itemSearch = q => S.items.filter(i => i.active !== false && (!q || i.name.toLowerCase().includes(q) || (i.code || '').toLowerCase().includes(q)));
  const itemLabel = i => `<span>${esc(i.name)} <small>${esc(i.code || '')}</small></span><small>${money(i.sale_price)}${showStock && !i.is_service ? ' · stock <b class="' + (i.stock > 0 ? '' : 'neg') + '">' + num(i.stock) + '</b>' : ''}</small>`;
  const add = it => {
    const ex = cart.find(l => l.item_id === it.id);
    if (ex) ex.qty = r2(ex.qty + 1); else cart.push({ item_id: it.id, name: it.name, unit: it.unit || '', qty: 1, rate: Number(it.sale_price) || 0 });
    qin.value = ''; draw(); qin.focus();
  };
  const newItem = txt => txt && !S.items.some(i => i.name.toLowerCase() === txt.toLowerCase())
    ? { html: `<b>＋ New item "${esc(txt)}"</b> <small>sell now, add cost & stock later</small>`, pick: () => quickItem(txt, it => { S.items.push(it); add(it); }) } : null;
  suggest(qin, itemSearch, itemLabel, add, newItem);
  qin.addEventListener('keydown', e => {
    if (e.key === 'Escape') { cart = []; draw(); return; }
    if (e.key !== 'Enter') return;
    const code = qin.value.trim().toLowerCase();
    const hit = code && S.items.find(i => (i.code || '').toLowerCase() === code);
    if (hit) { e.stopImmediatePropagation(); e.preventDefault(); add(hit); return; }   // barcode scanner
    if (!code && cart.length) { e.stopImmediatePropagation(); e.preventDefault(); save(false); }   // empty box + Enter = save
  }, true);
  function draw() {
    const box = $('#qlines', page);
    box.innerHTML = cart.length ? cart.map((l, i) => `<div class="qsline" data-i="${i}">
        <div class="nm"><b>${esc(l.name)}</b><small>${money(l.rate)} each</small></div>
        <div class="qty"><button type="button" data-m>−</button><input type="number" inputmode="decimal" step="any" value="${l.qty}" data-q><button type="button" data-p>+</button></div>
        <input class="rate" type="number" inputmode="decimal" step="any" value="${l.rate}" data-r title="Price">
        <b class="amt">${money(r2(l.qty * l.rate))}</b><button type="button" class="x" data-x title="Remove">✕</button></div>`).join('')
      : '<div class="empty small">Scan or search an item to start.</div>';
    $$('.qsline', box).forEach(row => {
      const l = cart[+row.dataset.i];
      $('[data-m]', row).onclick = () => { l.qty = r2(l.qty - 1); if (l.qty <= 0) cart.splice(cart.indexOf(l), 1); draw(); };
      $('[data-p]', row).onclick = () => { l.qty = r2(l.qty + 1); draw(); };
      $('[data-x]', row).onclick = () => { cart.splice(cart.indexOf(l), 1); draw(); qin.focus(); };
      $('[data-q]', row).onchange = e => { l.qty = Math.max(0, Number(e.target.value) || 0); if (!l.qty) cart.splice(cart.indexOf(l), 1); draw(); };
      $('[data-r]', row).onchange = e => { l.rate = Math.max(0, Number(e.target.value) || 0); draw(); };
    });
    const t = total();
    $('#qtot', page).textContent = money(t);
    $('#qsave', page).disabled = $('#qprint', page).disabled = !cart.length;
    change();
  }
  function change() {
    const g = Number($('#qgiven', page).value) || 0, t = total();
    $('#qchange', page).innerHTML = g && t ? (g >= t ? `<span class="pos">${money(r2(g - t))}</span>` : `<span class="neg">${money(r2(t - g))} short</span>`) : '-';
  }
  $('#qgiven', page).oninput = change;
  $('#qclear', page).onclick = () => { cart = []; $('#qgiven', page).value = ''; draw(); qin.focus(); };
  let saving = false;
  async function save(print) {
    if (saving || !cart.length) return;
    saving = true; $('#qsave', page).disabled = true;
    try {
      const t = await api('/txns', { method: 'POST', body: { id: newId(), type: 'sale', quick: true, made_at: new Date().toISOString(), items: cart.map(l => ({ ...l })) } });
      toast(`${t.number} saved · ${money(t.total)}`);
      cart = []; $('#qgiven', page).value = ''; draw();
      todayList.unshift(t); drawRecent(); nextNo();
      refreshLists().catch(() => {});
      if (print) { try { printTxn(t); } catch (e) { fail(e); } }
    } catch (e) { fail(e); }
    finally { saving = false; draw(); qin.focus(); }
  }
  $('#qsave', page).onclick = () => save(false);
  $('#qprint', page).onclick = () => save(true);
  function drawRecent() {
    const n = todayList.length, sum = r2(todayList.reduce((a, t) => a + (Number(t.total) || 0), 0));
    $('#qtoday', page).innerHTML = n ? `Today: <b>${n}</b> quick sale${n > 1 ? 's' : ''} · <b>${money(sum)}</b>` : '';
    $('#qrecent', page).innerHTML = n ? `<div class="txl">${todayList.slice(0, 30).map(t => `<a href="#/view/${t.id}"><div class="av c1">⚡</div>
        <div class="mid"><b>${esc(t.number)}</b><small>${esc(timeOf(t.created_at))}${t.user_name ? ' · ' + esc(t.user_name) : ''}${t.offline ? ' · waiting to upload' : ''}</small></div>
        <div class="amt">${money(t.total)}</div></a>`).join('')}</div>` : '<div class="empty small">No quick sales yet today.</div>';
  }
  async function nextNo() { try { const n = await api('/txns/next?quick=1'); $('#qsno', page).textContent = 'Next: ' + n.number; } catch { $('#qsno', page).textContent = 'QS'; } }
  async function loadToday() {
    try { const rows = await api('/txns?' + new URLSearchParams({ type: 'sale', from: todayStr(), to: todayStr() })); todayList = (rows || []).filter(r => r.quick); }
    catch { todayList = []; }
    drawRecent();
  }
  draw(); nextNo(); loadToday();
  setTimeout(() => qin.focus(), 60);
}
const timeOf = ts => { try { return new Date(ts).toLocaleTimeString('en-GB', { hour: 'numeric', minute: '2-digit', hour12: true }); } catch { return ''; } };

// ---------- bill screen (sale, purchase, returns, estimates, orders) ----------
// PC: one spreadsheet-like grid (type an item in the last row, Enter adds it). Phone: item cards + a full-screen
// "Add Items" sheet. Both share the same state (F), totals and save logic.
const isPhone = () => window.matchMedia('(max-width: 860px)').matches;
window.__formKeys = null;
document.addEventListener('keydown', e => {
  if (e.key === 'F2' && S.user && canType('sale') && !document.querySelector('.modal, .sheet')) { e.preventDefault(); location.hash = '#/quick'; return; }
  if (window.__formKeys && document.body.contains(window.__formKeys.el)) window.__formKeys.fn(e);
});

function lineForm(page, F, T, title, editId) {
  const s = S.settings, type = F.type, phone = isPhone();
  const saleSide = SALE_SIDE.includes(type);
  const noPay = ['estimate', 'sale_order'].includes(type);
  const hasMode = ['sale', 'purchase'].includes(type);           // Cash / Credit switch
  const showStock = can('see_stock');
  const canDisc = can('discount');
  const kinds = saleSide ? ['customer'] : ['supplier'];
  const pf = partyField(F, kinds, () => { drawLines(); });
  const priceFor = it => {
    if (!saleSide) return it.purchase_price || 0;
    const p = S.parties.find(x => x.id === F.party_id);
    return p && p.price_type === 'wholesale' && it.wholesale_price > 0 ? it.wholesale_price : it.sale_price;
  };
  const lineAmt = l => r2(l.qty * l.rate * (1 - (Number(l.disc_pct) || 0) / 100));
  const recvLabel = type === 'sale' ? 'Received' : type === 'sale_return' ? 'Refund paid' : type === 'purchase_return' ? 'Refund received' : 'Paid';
  if (F.mode == null) F.mode = editId && F.paid < (F.amount || 0) ? 'credit' : 'cash';
  const listHref = '#/list/' + (saleSide ? (noPay ? 'estimates' : 'sales') : 'purchases');
  // item search shows stock only - no prices (staff shouldn't see cost while billing)
  const itemLabel = i => `<span>${esc(i.name)} <small>${esc(i.code || '')}</small></span><small>${showStock && !i.is_service ? 'In stock: <b class="' + (i.stock > 0 ? '' : 'neg') + '">' + num(i.stock) + '</b> ' + esc(i.unit || '') : ''}</small>`;
  const itemSearch = q => S.items.filter(i => !q || i.name.toLowerCase().includes(q) || (i.code || '').toLowerCase().includes(q) || (i.category || '').toLowerCase().includes(q));
  const newItemExtra = cb => txt => txt && !S.items.some(i => i.name.toLowerCase() === txt.toLowerCase())
    ? { html: `<b>＋ New item "${esc(txt)}"</b> <small>sell now, add cost & stock later</small>`, pick: () => quickItem(txt, it => { S.items.push(it); cb(it); }) } : null;

  const modeSwitch = hasMode ? `<div class="seg" id="mode"><button type="button" data-m="credit" class="${F.mode === 'credit' ? 'on cr' : ''}">Credit</button><button type="button" data-m="cash" class="${F.mode === 'cash' ? 'on' : ''}">Cash</button></div>` : '';
  const totalsHTML = `
    ${canDisc ? `<div class="tr"><span>Discount</span><span class="dual"><input type="number" step="any" id="dpc" placeholder="0" inputmode="decimal"><i>%</i><i>Rs</i><input type="number" step="any" id="dc" value="${F.discount || ''}" placeholder="0" inputmode="decimal"></span></div>` : ''}
    ${s.tax_enabled || F.tax_pct ? `<div class="tr"><span>${esc(s.tax_label || 'Tax')} %</span><span class="dual"><input type="number" step="any" id="tx" value="${F.tax_pct || ''}" placeholder="0"><i>Rs</i><b id="txa" class="ro"></b></span></div>` : ''}
    <div class="tr big"><span>Total Amount</span><b id="tt2"></b></div>
    ${noPay ? '' : `<div class="tr"><label class="rchk"><input type="checkbox" id="rc"> ${recvLabel}</label><input type="number" step="any" id="pd" inputmode="decimal"></div>
    <div class="tr bal"><span>Balance Due</span><b id="bl"></b></div>`}`;
  const payNotes = `${noPay ? '' : `<label class="f">Payment type<select id="pm">${(s.payment_modes || ['Cash']).map(m => `<option ${m === F.payment_mode ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select></label>`}
    <label class="f">Description / notes<textarea id="nt" placeholder="Add note (optional)">${esc(F.notes)}</textarea></label>`;
  const footer = `<div class="billbar">
      ${editId ? '' : `<button type="button" class="btn o" id="sn" title="Ctrl+N">Save & New</button>`}
      <button type="button" class="btn" id="sv" title="Ctrl+S">Save</button>
      <button type="button" class="btn o ico" id="sh" title="Save & share / print (Ctrl+P)">⤴<span class="hide-m"> Share / Print</span></button></div>`;

  if (!phone) {
    page.innerHTML = `<div class="bill pc">
      <div class="billhead"><h1>${esc(title)}</h1>${modeSwitch}<span class="sp"></span>${editId ? '' : `<a class="btn o sm" href="${listHref}">View list</a>`}</div>
      <div class="billtop card"><div class="l">${pf.html}</div>
        <div class="r"><label class="kv"><span>${esc(T.label)} No.</span><input id="no" class="invno" maxlength="30" autocomplete="off" value="${esc(F.number || '')}" placeholder="Auto" title="Filled automatically. You can type your own number."></label><label class="kv"><span>Date</span><input type="date" id="dt" value="${F.date}"></label></div></div>
      <div class="card grid-card"><div class="tw"><table class="grid"><thead><tr><th class="c">#</th><th>Item</th><th class="n">Qty</th><th>Unit</th><th class="n">Price / unit</th>${canDisc ? '<th class="n">Disc %</th>' : ''}<th class="n">Amount</th><th></th></tr></thead>
        <tbody id="lb"></tbody>
        <tbody><tr class="entry"><td class="c">+</td><td colspan="${canDisc ? 6 : 5}"><input id="iin" placeholder="Type item name or scan barcode, then Enter" autocomplete="off"></td><td></td></tr></tbody>
        <tfoot><tr><td></td><td class="r">TOTAL</td><td class="n" id="tq"></td><td></td><td></td>${canDisc ? '<td></td>' : ''}<td class="n" id="st"></td><td></td></tr></tfoot></table></div></div>
      <div class="billbottom"><div class="card">${payNotes}</div><div class="card totals">${totalsHTML}</div></div>
      ${footer}<div class="small muted keys">Shortcuts: Enter add item · Ctrl+S save · Ctrl+N save & new · Ctrl+P save & print</div></div>`;
  } else {
    page.innerHTML = `<div class="bill ph1">
      <div class="billhead"><h1>${esc(title.replace(/^New /, ''))}</h1><span class="sp"></span>${modeSwitch}</div>
      <div class="card m0"><div class="row2"><label class="kv"><span>${esc(T.label)} No.</span><input id="no" class="invno" maxlength="30" autocomplete="off" value="${esc(F.number || '')}" placeholder="Auto" title="Filled automatically. You can type your own number."></label><label class="kv"><span>Date</span><input type="date" id="dt" value="${F.date}"></label></div></div>
      <div class="card m0">${pf.html}
        <div class="billed"><div class="bh">✔ Billed Items</div><div id="lb"></div><div class="small muted sumline"><span id="tq"></span><span>Subtotal <b id="st"></b></span></div></div>
        <button type="button" class="btn o addit" id="addit">＋ Add Items</button></div>
      <div class="card m0 totals">${totalsHTML}</div>
      <div class="card m0">${payNotes}</div>
      ${footer}</div>`;
  }
  pf.mount(page);
  document.body.classList.add('billmode');
  const lb = $('#lb'), pd = $('#pd'), rc = $('#rc');

  function stockWarn(l) {
    const it = l.item_id && S.items.find(x => x.id === l.item_id);
    return showStock && it && !it.is_service && T.stock < 0 && l.qty > it.stock ? `<span class="badge r">Stock ${num(it.stock)}</span>` : '';
  }
  function drawLines() {
    if (!phone) {
      lb.innerHTML = F.lines.map((l, i) => `<tr data-i="${i}"><td class="c muted">${i + 1}</td><td><b>${esc(l.name)}</b> ${stockWarn(l)}</td>
        <td class="n"><input class="qty" type="number" step="any" data-k="qty" value="${l.qty}"></td><td class="muted">${esc(l.unit || '')}</td>
        <td class="n"><input class="rate" type="number" step="any" data-k="rate" value="${l.rate}"></td>
        ${canDisc ? `<td class="n"><input class="disc" type="number" step="any" data-k="disc_pct" value="${l.disc_pct || ''}" placeholder="0"></td>` : ''}
        <td class="n" data-amt>${num(lineAmt(l))}</td><td><button type="button" class="x" data-del title="Remove">✕</button></td></tr>`).join('');
    } else {
      lb.innerHTML = F.lines.length ? F.lines.map((l, i) => `<div class="icard" data-i="${i}"><div class="t"><span class="no">#${i + 1}</span><b>${esc(l.name)}</b><span class="sp"></span><b>${money(lineAmt(l))}</b><button type="button" class="x" data-del>✕</button></div>
        <div class="d small muted"><span>${num(l.qty)} ${esc(l.unit || '')} × ${num(l.rate)}${l.disc_pct ? ' − ' + num(l.disc_pct) + '%' : ''}</span>${stockWarn(l)}</div></div>`).join('')
        : '<div class="empty small">No items yet. Tap “Add Items”.</div>';
    }
    calc();
  }
  if (!phone) {
    lb.addEventListener('input', e => {
      const tr = e.target.closest('tr'); const l = F.lines[Number(tr.dataset.i)]; if (!l) return;
      l[e.target.dataset.k] = Number(e.target.value) || 0;
      $('[data-amt]', tr).textContent = num(lineAmt(l)); calc();
    });
    lb.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.matches('input')) { e.preventDefault(); $('#iin').focus(); } });
  }
  lb.addEventListener('click', e => {
    if (e.target.closest('[data-del]')) { F.lines.splice(Number(e.target.closest('[data-i]').dataset.i), 1); drawLines(); return; }
    const card = phone && e.target.closest('.icard'); if (card) itemSheet(Number(card.dataset.i));
  });

  function addItem(it, qty) {
    const ex = F.lines.find(l => l.item_id && l.item_id === it.id);
    if (ex && qty == null) ex.qty = Number(ex.qty) + 1; else F.lines.push({ item_id: it.id, name: it.name, unit: it.unit, qty: qty == null ? 1 : qty, rate: priceFor(it), disc_pct: 0 });
    drawLines();
    return ex || F.lines[F.lines.length - 1];
  }

  // PC: item cell in the grid
  if (!phone) {
    const iin = $('#iin');
    const pick = it => { const ex = F.lines.find(l => l.item_id === it.id); addItem(it); iin.value = '';
      const row = lb.querySelector(`tr[data-i="${ex ? F.lines.indexOf(ex) : F.lines.length - 1}"] .qty`); if (row && !ex) { row.focus(); row.select(); } };
    suggest(iin, itemSearch, itemLabel, pick, newItemExtra(pick));
    iin.addEventListener('keydown', e => {   // barcode scanners type the code and press Enter
      if (e.key !== 'Enter') return;
      const code = iin.value.trim().toLowerCase(); const hit = code && S.items.find(i => (i.code || '').toLowerCase() === code);
      if (hit) { e.stopImmediatePropagation(); e.preventDefault(); addItem(hit); iin.value = ''; }
    }, true);
  }

  // Phone: full-screen sheet to search, then set qty / rate / discount
  function itemSheet(editIndex) {
    const bg = document.createElement('div'); bg.className = 'sheet';
    document.body.appendChild(bg);
    const close = () => bg.remove();
    const detail = (l, isNew) => {
      bg.innerHTML = `<div class="shead"><button type="button" class="back">←</button><h2>${isNew ? 'Add Items' : 'Edit Item'}</h2></div>
        <div class="sbody"><label class="f">Item name<input value="${esc(l.name)}" disabled></label>
          <div class="row2"><label class="f">Quantity<input id="sq" type="number" step="any" inputmode="decimal" value="${l.qty}"></label><label class="f">Unit<input value="${esc(l.unit || '-')}" disabled></label></div>
          <label class="f">Rate (price / unit)<input id="sr" type="number" step="any" inputmode="decimal" value="${l.rate}"></label>
          ${canDisc ? `<label class="f">Discount %<input id="sd" type="number" step="any" inputmode="decimal" value="${l.disc_pct || ''}" placeholder="0"></label>` : ''}
          <div class="card totals"><div class="tr"><span>Subtotal <small class="muted">(rate × qty)</small></span><b id="ssub"></b></div></div></div>
        <div class="billbar">${isNew ? '<button type="button" class="btn o" id="ssn">Save & New</button>' : '<button type="button" class="btn red" id="srm">Remove</button>'}<button type="button" class="btn" id="ssv">Save</button></div>`;
      const sq = $('#sq', bg), sr = $('#sr', bg), sd = $('#sd', bg);
      const upd = () => { $('#ssub', bg).textContent = money(lineAmt({ qty: Number(sq.value) || 0, rate: Number(sr.value) || 0, disc_pct: sd ? Number(sd.value) || 0 : 0 })); };
      [sq, sr, sd].forEach(x => x && x.addEventListener('input', upd)); upd();
      setTimeout(() => { sq.focus(); sq.select(); }, 50);
      const commit = () => { l.qty = Number(sq.value) || 0; l.rate = Number(sr.value) || 0; if (sd) l.disc_pct = Number(sd.value) || 0;
        if (isNew) { if (l.qty > 0) F.lines.push(l); } else if (l.qty <= 0) F.lines.splice(F.lines.indexOf(l), 1);
        drawLines(); };
      $('.back', bg).onclick = () => isNew ? search() : close();
      $('#ssv', bg).onclick = () => { commit(); close(); };
      $('#ssn', bg) && ($('#ssn', bg).onclick = () => { commit(); toast(l.name + ' added'); search(); });
      $('#srm', bg) && ($('#srm', bg).onclick = () => { F.lines.splice(F.lines.indexOf(l), 1); drawLines(); close(); });
    };
    const startNew = it => {
      const ex = F.lines.find(x => x.item_id && x.item_id === it.id);
      if (ex) return detail(ex, false);
      detail({ item_id: it.id, name: it.name, unit: it.unit, qty: 1, rate: priceFor(it), disc_pct: 0 }, true);
    };
    function search() {
      bg.innerHTML = `<div class="shead"><button type="button" class="back">←</button><h2>Add Items to ${esc(T.label)}</h2></div>
        <div class="sbody"><label class="f">Item name / code<input id="sin" placeholder="Search or scan barcode" autocomplete="off"></label>
        <div class="slist" id="sl"></div></div>`;
      const sin = $('#sin', bg), sl = $('#sl', bg);
      const draw = () => {
        const q = sin.value.trim().toLowerCase(), rows = itemSearch(q).slice(0, 60), ex = newItemExtra(startNew)(sin.value.trim());
        sl.innerHTML = `<div class="shint"><span>${q ? 'Matching items' : 'Saved items'}</span>${ex ? '<a href="#" id="snew">＋ Add New Item</a>' : ''}</div>` +
          (rows.length ? rows.map(i => `<div class="srow" data-id="${i.id}"><b>${esc(i.name)}</b><div class="small muted">${showStock && !i.is_service ? `<span>In stock: <b class="${i.stock > 0 ? '' : 'neg'}">${num(i.stock)}</b> ${esc(i.unit || '')}</span>` : i.is_service ? '<span>Service</span>' : ''}</div></div>`).join('') : '<div class="empty small">No item found.</div>');
        $('#snew', sl) && ($('#snew', sl).onclick = e => { e.preventDefault(); ex.pick(); });
      };
      sin.addEventListener('input', draw);
      sin.addEventListener('keydown', e => { if (e.key !== 'Enter') return; e.preventDefault();
        const code = sin.value.trim().toLowerCase(); const hit = S.items.find(i => (i.code || '').toLowerCase() === code) || itemSearch(code)[0];
        if (hit) startNew(hit); });
      sl.addEventListener('click', e => { const r = e.target.closest('.srow'); if (r) startNew(S.items.find(i => i.id === r.dataset.id)); });
      $('.back', bg).onclick = close;
      draw(); setTimeout(() => sin.focus(), 50);
    }
    if (editIndex != null) detail(F.lines[editIndex], false); else search();
  }
  $('#addit') && ($('#addit').onclick = () => itemSheet());

  // totals
  function calc() {
    const sub = r2(F.lines.reduce((a, l) => a + lineAmt(l), 0));
    const qty = r2(F.lines.reduce((a, l) => a + (Number(l.qty) || 0), 0));
    F.discount = $('#dc') ? Math.min(sub, Number($('#dc').value) || 0) : 0;
    F.tax_pct = $('#tx') ? Number($('#tx').value) || 0 : 0;
    const tax = r2((sub - F.discount) * F.tax_pct / 100);
    const total = r2(sub - F.discount + tax);
    F._total = total;
    $('#st').textContent = money(sub); $('#tt2').textContent = money(total);
    $('#tq').textContent = phone ? `Total qty: ${num(qty)}` : num(qty);
    if ($('#txa')) $('#txa').textContent = money(tax);
    if (pd) {
      if (!F.paidTouched) { F.paid = F.mode === 'credit' ? 0 : total; pd.value = F.paid; }
      const paid = Number(pd.value) || 0, bal = r2(total - paid);
      rc.checked = total > 0 && paid >= total;
      $('#bl').innerHTML = bal > 0 ? `<span class="${saleSide ? 'pos' : 'neg'}">${money(bal)}</span>${F.party_id ? '' : ' <span class="badge r">Select a party for udhaar</span>'}` : money(0);
    }
  }
  function setMode(m) {
    if (m === 'credit' && !F.party_id) { toast(`Select a ${saleSide ? 'customer' : 'supplier'} for credit (udhaar)`, true); $('#pin').focus(); }
    F.mode = m; F.paidTouched = false;
    $$('#mode button', page).forEach(b => { b.className = b.dataset.m === m ? 'on' + (m === 'credit' ? ' cr' : '') : ''; });
    calc();
  }
  $('#mode') && $('#mode').addEventListener('click', e => { const b = e.target.closest('[data-m]'); if (b) setMode(b.dataset.m); });
  if (pd) {
    pd.value = F.paid;
    pd.addEventListener('input', () => { F.paidTouched = true; calc(); });
    rc.addEventListener('change', () => {
      if (!rc.checked && !F.party_id) { rc.checked = true; return toast(`Select a ${saleSide ? 'customer' : 'supplier'} first to give udhaar`, true); }
      F.paidTouched = true; pd.value = rc.checked ? F._total : 0; calc();
    });
  }
  const dc = $('#dc'), dpc = $('#dpc');
  dc && dc.addEventListener('input', () => { dpc.value = ''; calc(); });
  dpc && dpc.addEventListener('input', () => { const sub = F.lines.reduce((a, l) => a + lineAmt(l), 0); dc.value = dpc.value === '' ? '' : r2(sub * (Number(dpc.value) || 0) / 100); calc(); });
  $('#tx') && $('#tx').addEventListener('input', calc);

  async function save(after) {
    if (!F.lines.length) return toast('Add at least one item', true);
    const body = { type, date: $('#dt').value, party_id: F.party_id, party_name: F.party_id ? '' : $('#pin').value.trim(), items: F.lines, discount: F.discount, tax_pct: F.tax_pct,
      paid: pd ? Number(pd.value) || 0 : 0, payment_mode: $('#pm') ? $('#pm').value : 'Cash', notes: $('#nt').value, ref_id: F.ref_id };
    // number: left as suggested = automatic (the server gives the next free one, so two devices never clash)
    const noV = $('#no').value.trim();
    if (editId) body.number = noV || F.number; else if (noTouched && noV) body.number = noV;
    const p = S.parties.find(x => x.id === F.party_id);
    if (p && p.credit_limit > 0 && type === 'sale' && p.balance + F._total - body.paid > p.credit_limit && !(await confirmBox(`${p.name} will go over the credit limit of ${money(p.credit_limit)}. Save anyway?`))) return;
    $$('.billbar .btn', page).forEach(b => b.disabled = true);
    try {
      const t = await api(editId ? '/txns/' + editId : '/txns', { method: editId ? 'PUT' : 'POST', body });
      toast(`${t.label} ${t.number} saved`);
      refreshLists().catch(() => {});
      if (after === 'share') { location.hash = '#/view/' + t.id + '?share=1'; return; }
      if (after === 'print') { location.hash = '#/view/' + t.id + '?print=1'; return; }
      if (after === 'new') { if (location.hash === '#/new/' + type) route(); else location.hash = '#/new/' + type; }
      else location.hash = '#/view/' + t.id;
    } catch (e) { fail(e); $$('.billbar .btn', page).forEach(b => b.disabled = false); }
  }
  let noTouched = false;
  $('#no').oninput = () => { noTouched = true; };
  $('#no').onfocus = e => e.target.select();
  if (!editId) rpc('/txns/next', 'GET', null, { type }).then(r => { if (!noTouched && r && r.number) { $('#no').value = r.number; $('#no').placeholder = r.number; } }).catch(() => {});
  $('#sv').onclick = () => save();
  $('#sh').onclick = () => save('share');
  $('#sn') && ($('#sn').onclick = () => save('new'));
  window.__formKeys = { el: $('.bill', page), fn: e => {
    if (!(e.ctrlKey || e.metaKey) || $('.modal-bg') || $('.sheet')) return;
    const k = e.key.toLowerCase();
    if (k === 's') { e.preventDefault(); save(); } else if (k === 'n' && !editId) { e.preventDefault(); save('new'); } else if (k === 'p') { e.preventDefault(); save('print'); }
  } };
  drawLines();
  if (!phone) { if (!F.party_id && type !== 'sale') $('#pin').focus(); else $('#iin').focus(); }
}

function simpleForm(page, F, T, title, editId) {
  const s = S.settings, type = F.type;
  const pf = type === 'expense' ? null : partyField(F, null, p => effect(p), type === 'payment_in' ? 'customer' : 'supplier');
  page.innerHTML = `<div class="ph"><h1>${esc(title)}</h1><a class="btn o sm" href="#/list/${type === 'expense' ? 'expenses' : 'payments'}">View list</a></div>
  <div class="card" style="max-width:620px"><form id="sfm">
    ${pf ? pf.html : `<label class="f">Expense category<select name="category">${(s.expense_categories || ['Other']).map(c => `<option ${c === F.category ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></label>`}
    <div class="row"><label class="f">Amount<input name="amount" type="number" step="any" inputmode="decimal" required value="${F.amount}"></label>
    <label class="f">Date<input name="date" type="date" value="${F.date}"></label></div>
    ${pf ? '<p class="small muted" id="eff" style="margin:-4px 0 10px"></p>' : ''}
    <label class="f">Payment mode<select name="payment_mode">${(s.payment_modes || ['Cash']).map(m => `<option ${m === F.payment_mode ? 'selected' : ''}>${esc(m)}</option>`).join('')}</select></label>
    <label class="f">Notes<textarea name="notes" placeholder="${type === 'expense' ? 'e.g. December electricity bill' : 'e.g. cheque no., reference'}">${esc(F.notes)}</textarea></label>
    ${editId ? '' : `<div class="phpend"><button type="button" class="btn o sm" id="aph">📎 Add photo${type === 'expense' ? ' of bill' : ' of slip / old record'}</button><span class="small muted" id="aphn"></span></div>`}
    <div class="actions"><button class="btn" name="_s" value="1">Save</button>${type === 'expense' ? '' : '<button type="button" class="btn a" id="sp">Save & Print Receipt</button>'}</div>
  </form></div>`;
  // shows what this payment does to the party's balance (e.g. cash given to a customer adds to what they owe)
  function effect(p) {
    const box = $('#eff', page); if (!box) return;
    p = p || S.parties.find(x => x.id === F.party_id);
    const amt = +($('[name=amount]', page) || {}).value || 0;
    if (!p) { box.innerHTML = type === 'payment_out' ? 'Cash Out works for customers too: e.g. money you gave or returned to a customer, or an old payment from before.' : 'Payment In works for suppliers too: e.g. a refund a supplier gave you.'; return; }
    const now = +p.balance || 0, after = now + (type === 'payment_out' ? amt : -amt);
    box.innerHTML = `Balance now: ${balBadge(now)}${amt ? ` → after saving: <b>${balBadge(editId ? now : after)}</b>${editId ? ' (already counted)' : ''}` : ''}`;
  }
  if (pf) { pf.mount(page); effect(); $('[name=amount]', page).addEventListener('input', () => effect()); }
  let photos = [];
  $('#aph', page) && ($('#aph', page).onclick = () => {
    const inp = document.createElement('input'); inp.type = 'file'; inp.accept = 'image/*'; inp.multiple = true;
    inp.onchange = () => { photos = photos.concat([...inp.files]); $('#aphn', page).textContent = photos.length ? ` ${photos.length} photo${photos.length > 1 ? 's' : ''} will be saved with this entry` : ''; };
    inp.click();
  });
  const save = async print => {
    const b = { ...formData($('#sfm')), type, party_id: F.party_id };
    delete b._s;
    try {
      const t = await api(editId ? '/txns/' + editId : '/txns', { method: editId ? 'PUT' : 'POST', body: b });
      toast(`${t.label} ${t.number} saved`); refreshLists().catch(() => {});
      if (photos.length) {
        if (/^[0-9a-f-]{36}$/.test(String(t.id)) && navigator.onLine) {
          try { await uploadPhotos(photos, { txn_id: t.id, party_id: F.party_id || undefined, note: b.notes || '' }); toast(`${t.label} ${t.number} saved with ${photos.length} photo${photos.length > 1 ? 's' : ''} ✔`); }
          catch (e) { toast('Entry saved, but the photo did not upload: ' + e.message + ' Open the entry later and use "+ Attach photo".'); }
        } else toast('Entry saved offline. Photos need internet: open the entry later and use "+ Attach photo".');
      }
      location.hash = '#/view/' + t.id + (print ? '?print=1' : '');
    } catch (e) { fail(e); }
  };
  $('#sfm').onsubmit = e => { e.preventDefault(); save(false); };
  $('#sp') && ($('#sp').onclick = () => { if ($('#sfm').reportValidity()) save(true); });
}

// ---------- view / print ----------
async function pageView(page, id, q = {}) {
  const t = await api('/txns/' + id);
  const html = invoiceHTML(t, 'a4');
  const canConvert = ['estimate', 'sale_order'].includes(t.type) && t.status !== 'converted';
  page.innerHTML = `<div class="ph"><h1>${esc(t.label)} ${esc(t.number)}</h1>
    <div class="actions">
      <button class="btn a" id="pp">🖨 Print</button><button class="btn o" id="ps">📤 Share</button><button class="btn o" id="pt">More print options</button>
      ${t.party_phone ? '<button class="btn g" id="wa">WhatsApp</button>' : ''}
      ${canConvert ? `<a class="btn" href="#/new/sale?from=${t.id}">Convert to Sale</a>` : ''}
      ${canType('sale_return') && t.type === 'sale' ? `<a class="btn o" href="#/new/sale_return?from=${t.id}">Return</a>` : ''}
      ${canType('purchase') && t.type === 'purchase' ? `<a class="btn o" href="#/new/purchase_return?from=${t.id}">Return</a>` : ''}
      ${can('edit_delete') && canType(t.type) ? `<a class="btn o hide-m" href="#/edit/${t.id}">Edit</a><button class="btn red hide-m" data-del>Delete</button>` : ''}
    </div></div>
    ${can('edit_delete') && canType(t.type) ? `<div class="vbar"><button type="button" class="vb-del" data-del>Delete</button><a class="vb-edit" href="#/edit/${t.id}">Edit</a></div>` : ''}
    <div class="small muted" style="margin-bottom:10px">Created by ${esc(t.user_name || '-')} on ${esc(t.created_at)}${t.updated_at ? ' · edited ' + esc(t.updated_at) : ''}${t.party_id ? ` · <a href="#/party/${t.party_id}">Open party ledger</a>` : ''}</div>
    <div id="phc"></div>
    <div class="card" style="padding:0;overflow:hidden"><iframe id="pv" style="width:100%;height:900px;border:0;background:#fff"></iframe></div>`;
  $('#pv').srcdoc = html;
  if (!/^tmp|^off/i.test(String(t.id)) && /^[0-9a-f-]{36}$/.test(String(t.id))) photosCard($('#phc', page), { txn_id: t.id, party_id: t.party_id || undefined, title: 'Photos', empty: 'Attach a photo of the paper bill, slip or receipt.' }); else $('#phc', page).remove();
  $('#pp').onclick = () => directPrint(t).catch(fail);
  $('#ps').onclick = () => shareSheet(t);
  $('#pt').onclick = () => thermalModal(t);
  if (q.print) { history.replaceState(null, '', '#/view/' + t.id); setTimeout(() => printTxn(t), 150); }
  if (q.share) { history.replaceState(null, '', '#/view/' + t.id); setTimeout(() => thermalModal(t), 150); }
  $('#wa') && ($('#wa').onclick = () => whatsapp(t.party_phone, txnMessage(t)));
  $$('[data-del]', page).forEach(b => b.onclick = async () => {
    if (!(await confirmBox(`Do you really want to delete this transaction?\n${t.label} ${t.number} · ${money(t.total)}. Stock and party balance will be reversed.`, { title: 'Delete', yes: 'Delete' }))) return;
    try { await api('/txns/' + t.id, { method: 'DELETE' }); toast('Deleted'); refreshLists(); history.back(); } catch (e) { fail(e); }
  });
}
function txnMessage(t) {
  const c = S.settings.company_name || '';
  let m = `Assalam o Alaikum ${t.party_name},\n${t.label} ${t.number} dated ${fmtDate(t.date)}\nAmount: ${money(t.total)}`;
  if (LINE_TYPES.includes(t.type) && !['estimate', 'sale_order'].includes(t.type)) m += `\nPaid: ${money(t.paid)}\nBalance of this bill: ${money(t.total - t.paid)}`;
  if (t.party_balance !== null && t.party_balance !== undefined) m += `\nYour total balance: ${money(Math.abs(t.party_balance))} ${t.party_balance >= 0 ? '(due)' : '(advance)'}`;
  return m + `\n\nThank you,\n${c}${S.settings.company_phone ? '\n' + S.settings.company_phone : ''}`;
}
function whatsapp(phone, text) {
  let p = String(phone || '').replace(/\D/g, '');
  if (p.startsWith('00')) p = p.slice(2); else if (p.startsWith('0')) p = '92' + p.slice(1);
  const url = 'https://wa.me/' + p + '?text=' + encodeURIComponent(text);
  if (BRIDGE) BRIDGE.openUrl(url); else window.open(url, '_blank');
}
function saveFile(name, text, type) {
  if (BRIDGE) { BRIDGE.saveFile(name, text); return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click();
}
function printHTML(html) {
  if (BRIDGE) { BRIDGE.printHtml(html); return; }
  const f = document.createElement('iframe');
  f.style.cssText = 'position:fixed;right:0;bottom:0;width:0;height:0;border:0';
  document.body.appendChild(f);
  f.onload = () => { setTimeout(() => { f.contentWindow.focus(); f.contentWindow.print(); setTimeout(() => f.remove(), 60000); }, 250); };
  f.srcdoc = html;
}
function printTxn(t, size) {
  size = size || S.settings.print_size || 'a4';
  if (size.startsWith('thermal')) return thermalModal(t);
  printHTML(invoiceHTML(t, 'a4'));
}

function invoiceHTML(t, size) {
  const s = S.settings, cur = s.currency || 'Rs';
  const m = n => cur + ' ' + num(n);
  const thermal = String(size).startsWith('thermal');
  const w58 = size === 'thermal58' || (size === 'thermal' && Number(S.settings.thermal_width || 58) === 58);
  const hasLines = t.items && t.items.length;
  const isPay = ['payment_in', 'payment_out'].includes(t.type);
  const showDisc = hasLines && t.items.some(i => i.disc_pct);
  const prevBal = t.party_balance !== null && t.party_balance !== undefined && s.show_balance_on_invoice && t.party_id;
  const css = thermal
    ? (w58 ? `@page{size:58mm auto;margin:1mm}body{font-family:Arial,sans-serif;font-size:11px;width:54mm;margin:0 auto;padding:4px 0;color:#000;background:#fff}h1{font-size:14px;margin:0;text-align:center}`
          : `@page{size:80mm auto;margin:3mm}body{font-family:Arial,sans-serif;font-size:12px;width:74mm;margin:0 auto;padding:4px 0;color:#000;background:#fff}h1{font-size:16px;margin:0;text-align:center}`) + `.c{text-align:center}table{width:100%;border-collapse:collapse}td,th{padding:2px 0;font-size:11.5px;text-align:left}.n{text-align:right}hr{border:0;border-top:1px dashed #000;margin:5px 0}.b{font-weight:bold}.big{font-size:15px}`
    : `@page{size:A4;margin:12mm}body{font-family:"Segoe UI",Arial,sans-serif;font-size:13px;color:#1d2731;margin:0;padding:18px}
      .hd{display:flex;justify-content:space-between;border-bottom:3px solid #0f2a44;padding-bottom:12px;margin-bottom:14px}
      h1{font-size:24px;margin:0;color:#0f2a44}.tag{color:#555;margin-top:2px}.ttl{font-size:20px;font-weight:700;color:#f05a28;text-align:right}
      .meta{display:flex;justify-content:space-between;gap:20px;margin-bottom:14px}.box{background:#f5f8fa;padding:10px 12px;border-radius:6px;flex:1}
      .lbl{font-size:11px;text-transform:uppercase;color:#6b7785;letter-spacing:.05em}table{width:100%;border-collapse:collapse}
      th{background:#0f2a44;color:#fff;padding:7px 8px;text-align:left;font-size:12px}td{padding:7px 8px;border-bottom:1px solid #e2e7ec}.n{text-align:right}
      .tot{width:300px;margin-left:auto;margin-top:10px}.tot td{border:0;padding:4px 8px}.tot .g td{font-size:16px;font-weight:700;border-top:2px solid #0f2a44}
      .words{margin-top:10px;font-style:italic}.terms{margin-top:22px;font-size:12px;color:#555;border-top:1px solid #e2e7ec;padding-top:8px}
      .sig{margin-top:50px;display:flex;justify-content:space-between}.sig div{border-top:1px solid #333;padding-top:4px;width:200px;text-align:center;font-size:12px}`;
  const company = `${esc(s.company_name || '')}`;
  const contact = [s.company_address, s.company_phone, s.company_email].filter(Boolean).map(esc).join(' · ');
  let body;
  if (thermal) {
    body = `${s.logo ? `<div class="c"><img src="${s.logo}" style="max-width:60%;max-height:80px;filter:grayscale(1) contrast(1.4)"></div>` : ''}<h1>${company}</h1>${s.company_tagline ? `<div class="c">${esc(s.company_tagline)}</div>` : ''}<div class="c">${contact}</div>${s.company_ntn ? `<div class="c">NTN: ${esc(s.company_ntn)}</div>` : ''}<hr>
      <div class="b c">${esc(t.label)}</div><div>No: ${esc(t.number)} &nbsp; Date: ${fmtDate(t.date)}</div>${t.party_name ? `<div>Party: ${esc(t.party_name)}</div>` : ''}<hr>`;
    if (hasLines) body += `<table><tr><th>Item</th><th class="n">Qty</th><th class="n">Rate</th><th class="n">Amt</th></tr>${t.items.map(i => `<tr><td colspan="4">${esc(i.name)}</td></tr><tr><td></td><td class="n">${num(i.qty)}</td><td class="n">${num(i.rate)}${i.disc_pct ? ' -' + num(i.disc_pct) + '%' : ''}</td><td class="n">${num(i.amount)}</td></tr>`).join('')}</table><hr>
      <table><tr><td>Subtotal</td><td class="n">${num(t.subtotal)}</td></tr>${t.discount ? `<tr><td>Discount</td><td class="n">-${num(t.discount)}</td></tr>` : ''}${t.tax ? `<tr><td>${esc(s.tax_label || 'Tax')} ${num(t.tax_pct)}%</td><td class="n">${num(t.tax)}</td></tr>` : ''}
      <tr class="b big"><td>TOTAL</td><td class="n">${m(t.total)}</td></tr>${['estimate', 'sale_order'].includes(t.type) ? '' : `<tr><td>Paid (${esc(t.payment_mode)})</td><td class="n">${num(t.paid)}</td></tr>${t.total - t.paid > 0 ? `<tr class="b"><td>Balance</td><td class="n">${num(t.total - t.paid)}</td></tr>` : ''}`}
      ${prevBal ? `<tr><td>Total account balance</td><td class="n">${num(t.party_balance)}</td></tr>` : ''}</table>`;
    else body += `<table><tr class="b big"><td>Amount</td><td class="n">${m(t.total)}</td></tr><tr><td>Mode</td><td class="n">${esc(t.payment_mode)}</td></tr>${t.category ? `<tr><td>Category</td><td class="n">${esc(t.category)}</td></tr>` : ''}${prevBal ? `<tr><td>Balance now</td><td class="n">${num(t.party_balance)}</td></tr>` : ''}</table>`;
    body += `${t.notes ? `<hr><div>${esc(t.notes)}</div>` : ''}<hr><div class="c">${esc(s.invoice_terms || 'Thank you!')}</div><div class="c" style="font-size:10px;margin-top:4px">By ${esc(t.user_name || '')}</div>`;
  } else {
    body = `<div class="hd"><div style="display:flex;gap:14px;align-items:center">${s.logo ? `<img src="${s.logo}" style="max-height:70px;max-width:140px">` : ''}<div><h1>${company}</h1>${s.company_tagline ? `<div class="tag">${esc(s.company_tagline)}</div>` : ''}<div class="tag">${contact}</div>${s.company_ntn ? `<div class="tag">NTN: ${esc(s.company_ntn)}</div>` : ''}</div></div>
      <div><div class="ttl">${esc(t.label)}</div><div style="text-align:right">No. <b>${esc(t.number)}</b><br>Date: ${fmtDate(t.date)}</div></div></div>
      <div class="meta"><div class="box"><div class="lbl">${t.type === 'expense' ? 'Category' : t.type === 'payment_in' ? 'Received from' : t.type === 'payment_out' ? 'Paid to' : SALE_SIDE.includes(t.type) ? 'Bill to' : 'Supplier'}</div><b>${esc(t.type === 'expense' ? t.category : t.party_name)}</b>
      ${t.party_phone ? `<div>${esc(t.party_phone)}</div>` : ''}${t.party_address ? `<div>${esc(t.party_address)}</div>` : ''}</div>
      ${!hasLines ? `<div class="box"><div class="lbl">Payment mode</div><b>${esc(t.payment_mode)}</b></div>` : ''}</div>`;
    if (hasLines) {
      body += `<table><thead><tr><th>#</th><th>Item</th><th class="n">Qty</th><th>Unit</th><th class="n">Rate</th>${showDisc ? '<th class="n">Disc</th>' : ''}<th class="n">Amount</th></tr></thead><tbody>
        ${t.items.map((i, k) => `<tr><td>${k + 1}</td><td>${esc(i.name)}</td><td class="n">${num(i.qty)}</td><td>${esc(i.unit || '')}</td><td class="n">${num(i.rate)}</td>${showDisc ? `<td class="n">${i.disc_pct ? num(i.disc_pct) + '%' : ''}</td>` : ''}<td class="n">${num(i.amount)}</td></tr>`).join('')}</tbody></table>
        <table class="tot"><tr><td>Subtotal</td><td class="n">${m(t.subtotal)}</td></tr>${t.discount ? `<tr><td>Discount</td><td class="n">- ${m(t.discount)}</td></tr>` : ''}${t.tax ? `<tr><td>${esc(s.tax_label || 'Tax')} @ ${num(t.tax_pct)}%</td><td class="n">${m(t.tax)}</td></tr>` : ''}
        <tr class="g"><td>Total</td><td class="n">${m(t.total)}</td></tr>
        ${['estimate', 'sale_order'].includes(t.type) ? '' : `<tr><td>${t.type === 'sale' ? 'Received' : 'Paid'} (${esc(t.payment_mode)})</td><td class="n">${m(t.paid)}</td></tr><tr><td><b>Balance due</b></td><td class="n"><b>${m(t.total - t.paid)}</b></td></tr>`}
        ${prevBal ? `<tr><td>Previous balance</td><td class="n">${m(t.party_balance - (t.type === 'sale' ? t.total - t.paid : 0))}</td></tr><tr><td><b>Total account balance</b></td><td class="n"><b>${m(t.party_balance)}</b></td></tr>` : ''}</table>`;
    } else {
      body += `<table class="tot" style="margin-left:0;width:100%"><tr class="g"><td>Amount ${t.type === 'payment_in' ? 'received' : 'paid'}</td><td class="n">${m(t.total)}</td></tr>${prevBal ? `<tr><td>Account balance after this</td><td class="n">${m(t.party_balance)} ${t.party_balance >= 0 ? '(due)' : '(advance)'}</td></tr>` : ''}</table>`;
    }
    body += `<div class="words">Amount in words: ${inWords(t.total)} ${cur === 'Rs' ? 'Rupees' : esc(cur)} only</div>${t.notes ? `<div style="margin-top:8px"><b>Notes:</b> ${esc(t.notes)}</div>` : ''}
      ${s.invoice_terms ? `<div class="terms"><b>Terms:</b> ${esc(s.invoice_terms)}</div>` : ''}
      <div class="sig"><div>Customer signature</div><div>For ${company}</div></div><div style="font-size:10px;color:#999;margin-top:20px">Prepared by ${esc(t.user_name || '')}</div>`;
  }
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${esc(t.label)} ${esc(t.number)}</title><style>${css}</style></head><body>${body}</body></html>`;
}

// ---------- lists ----------
const LISTS = {
  sales: { title: 'Sale Invoices & Returns', types: 'sale,sale_return', add: [['sale', '+ New Sale'], ['sale_return', '+ Sale Return']] },
  estimates: { title: 'Estimates & Sale Orders', types: 'estimate,sale_order', add: [['estimate', '+ Estimate'], ['sale_order', '+ Sale Order']] },
  purchases: { title: 'Purchase Bills & Returns', types: 'purchase,purchase_return', add: [['purchase', '+ New Purchase'], ['purchase_return', '+ Purchase Return']] },
  payments: { title: 'Payments In & Out', types: 'payment_in,payment_out', add: [['payment_in', '+ Payment In'], ['payment_out', '+ Payment Out']] },
  expenses: { title: 'Expenses', types: 'expense', add: [['expense', '+ Add Expense']] },
  mine: { title: 'My Entries', types: '', add: [['sale', '+ New Sale']] },
};
function monthStart() { return todayStr().slice(0, 8) + '01'; }
// bill lists: every bill, newest first, 50 at a time ("Load more"), search across all dates, optional date buttons.
// (Before 3.3.10 the list opened on "this month", so on the 1st of a month it looked empty.)
const PAGE = 50;
const ICON = {
  search: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  filter: '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M3 5h18l-7 8v6l-4 2v-8z"/></svg>',
  print: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="M7 9V3h10v6"/><rect x="3" y="9" width="18" height="8" rx="2"/><path d="M7 14h10v7H7z"/></svg>',
  share: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="M14 5l7 6-7 6v-4c-5 0-8 1.5-11 5 1-5 4-9 11-10z"/></svg>',
  more: '<svg viewBox="0 0 24 24" width="24" height="24" fill="currentColor"><circle cx="12" cy="5" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="12" cy="19" r="2"/></svg>' };
const TAG_TXT = { sale: 'Sale', sale_return: 'Sale return', purchase: 'Purchase', purchase_return: 'Purchase return', payment_in: 'Payment in', payment_out: 'Payment out', expense: 'Expense', estimate: 'Estimate', sale_order: 'Sale order', purchase_order: 'Purchase order' };
const TAG_CLS = { sale: 'g', sale_return: 'o', purchase: 'b', purchase_return: 'o', payment_in: 'g', payment_out: 'r', expense: 'r', estimate: 'p', sale_order: 'p', purchase_order: 'p' };
const shortDate = d => { try { const x = new Date(d + 'T00:00:00'); return x.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) + ', ' + String(x.getFullYear()).slice(2); } catch { return d; } };
// phone: one card per bill (like Vyapar): party, type, number, date, total, balance, print / share / more
function txnCards(rows) {
  return rows.map(r => {
    const bill = LINE_TYPES.includes(r.type) && !['estimate', 'sale_order', 'purchase_order'].includes(r.type);
    const bal = bill ? r2(r.total - r.paid) : null;
    return `<div class="tcard" data-id="${r.id}">
      <div class="tc-top"><div class="tc-who"><b>${esc(r.party_name || r.category || 'Cash Customer')}</b><span class="tc-tag ${TAG_CLS[r.type] || ''}">${esc(r.quick ? 'QUICK SALE' : (TAG_TXT[r.type] || r.label || r.type).toUpperCase())}</span></div>
        <div class="tc-no">#${esc(r.number)}<br>${esc(shortDate(r.date))}</div></div>
      <div class="tc-bot"><div><small>Total</small><b>${money(r.total)}</b></div><div>${bal !== null ? `<small>Balance</small><b class="${bal > 0 ? 'neg' : ''}">${money(bal)}</b>` : `<small>${esc(r.payment_mode || '')}</small>`}</div>
        <div class="tc-act"><button type="button" data-act="print" title="Print">${ICON.print}</button><button type="button" data-act="share" title="Share">${ICON.share}</button><button type="button" data-act="more" title="More">${ICON.more}</button></div></div></div>`;
  }).join('');
}
// Print button: goes straight to the printer type chosen in Settings (like Vyapar).
//   A4 setting -> A4 invoice.  Receipt setting -> Bluetooth printer (Android) / printer app (iPhone) / thermal printer (PC).
async function directPrint(t) {
  if (!String(S.settings.print_size || 'a4').startsWith('thermal')) return printHTML(invoiceHTML(t, 'a4'));
  const size = receiptSize();
  if (BT.ok()) return btPrinter() ? btPrintTxn(t) : thermalModal(t);
  if (IOS) return shareReceipt(t, 'png', size);
  if (SERIAL.ok()) { try { if ((await navigator.serial.getPorts()).length) return serialPrintTxn(t, false); } catch { } }
  return printHTML(invoiceHTML(t, size));
}
// Share button: "Share as Image / Share as PDF", with "Make this as default" (kept on this device)
function shareSheet(t, ask) {
  const size = String(S.settings.print_size || 'a4').startsWith('thermal') ? receiptSize() : 'a4';
  const def = store.get('sl_share_default');
  if (!ask && (def === 'png' || def === 'pdf')) return shareReceipt(t, def, size).catch(fail);
  modal('Share transaction', `<div class="sharegrid"><button class="btn sh-img" data-k="png">🖼 Share as Image</button><button class="btn sh-pdf" data-k="pdf">📑 Share as PDF</button></div>
    <label class="chk"><input type="checkbox" id="shdef" ${def ? 'checked' : ''}> Make this as default</label>
    <p class="small muted" style="margin:4px 0 0">To change it later: ⋮ on a bill → Share options.</p>`, (el, close) => {
    $$('[data-k]', el).forEach(b => b.onclick = () => {
      if ($('#shdef', el).checked) store.set('sl_share_default', b.dataset.k); else store.set('sl_share_default', null);
      close(); shareReceipt(t, b.dataset.k, size).catch(fail);
    });
  });
}
async function cardClick(e) {
  const card = e.target.closest('.tcard'); if (!card) return;
  const btn = e.target.closest('[data-act]'), id = card.dataset.id;
  if (!btn) { location.hash = '#/view/' + id; return; }
  try {
    const t = await api('/txns/' + id);
    if (btn.dataset.act === 'print') return directPrint(t);
    if (btn.dataset.act === 'share') return shareSheet(t);
    modal(`${esc(t.label)} ${esc(t.number)}`, `<div class="sheetlist">
        <button class="btn o w" data-m="open">📄 Open bill</button>
        ${can('edit_delete') && canType(t.type) ? '<button class="btn o w" data-m="edit">✏️ Edit</button>' : ''}
        <button class="btn o w" data-m="a4">🖨 Print A4</button><button class="btn o w" data-m="rc">🧾 Receipt / other printer</button><button class="btn o w" data-m="sh">📤 Share options</button>
        ${t.party_id ? '<button class="btn o w" data-m="party">👤 Open party</button>' : ''}</div>`, (el, close) => {
      $$('[data-m]', el).forEach(b => b.onclick = () => { close(); const m = b.dataset.m;
        if (m === 'open') location.hash = '#/view/' + t.id; else if (m === 'edit') location.hash = '#/edit/' + t.id;
        else if (m === 'a4') printHTML(invoiceHTML(t, 'a4')); else if (m === 'rc') thermalModal(t); else if (m === 'sh') shareSheet(t, true); else if (m === 'party') location.hash = '#/party/' + t.party_id; });
    });
  } catch (er) { fail(er); }
}
async function pageList(page, key, q) {
  const L = LISTS[key]; if (!L) throw new Error('Unknown list');
  let from = q.from || '', to = q.to || '', text = q.q || '', shown = 0, rows = [], total = null, busy = false;
  const RANGES = [['all', 'All'], ['today', 'Today'], ['month', 'This month'], ['lmonth', 'Last month'], ['3month', 'Last 3 months']];
  const curRange = () => { if (!from && !to) return 'all'; for (const [k] of RANGES) { const r = rangeOf(k); if (r[0] === from && r[1] === to) return k; } return 'custom'; };
  page.innerHTML = `<div class="ph"><h1>${L.title}</h1><div class="actions">${L.add.filter(([t]) => canType(t)).map(([t, l]) => `<a class="btn ${t.includes('return') ? 'o' : ''}" href="#/new/${t}">${l}</a>`).join('')}</div></div>
    <div class="lsearch"><span class="ls-ic">${ICON.search}</span><input id="fq" type="search" placeholder="Search all bills: number, party, item, amount" value="${esc(text)}" autocomplete="off">
      <button type="button" class="ls-filter" id="ftog" title="Dates">${ICON.filter}<i class="dot" hidden></i></button></div>
    <div class="chips" id="rch"></div>
    <div id="lst"><div class="card empty">Loading…</div></div>
    <div id="more" style="text-align:center;margin:10px 0 20px"></div>`;
  const drawChips = () => {
    const cur = curRange();
    $('#ftog .dot', page).hidden = cur === 'all';
    $('#ftog', page).classList.toggle('on', cur !== 'all');
    $('#rch', page).innerHTML = RANGES.map(([k, l]) => `<button type="button" class="chip ${cur === k ? 'on' : ''}" data-r="${k}">${l}</button>`).join('')
      + `<button type="button" class="chip ${cur === 'custom' ? 'on' : ''}" data-r="custom">📅 Pick dates</button>`
      + `<span class="chip-dates ${cur === 'custom' ? 'on' : ''}"><input type="date" id="f1" value="${from}"><span>to</span><input type="date" id="f2" value="${to}"><button type="button" class="btn sm" id="fg">Show</button></span>`;
    $$('.chip[data-r]', page).forEach(b => b.onclick = () => {
      if (b.dataset.r === 'custom') { $('.chip-dates', page).classList.add('on'); $$('.chip', page).forEach(c => c.classList.toggle('on', c === b)); if (!$('#f1', page).value) $('#f1', page).value = monthStart(); if (!$('#f2', page).value) $('#f2', page).value = todayStr(); return; }
      const r = rangeOf(b.dataset.r); from = r[0]; to = r[1]; reload();
    });
    $('#fg', page).onclick = () => { from = $('#f1', page).value; to = $('#f2', page).value; if (from && to && from > to) [from, to] = [to, from]; reload(); };
  };
  const params = (extra = {}) => { const p = new URLSearchParams({ from, to, q: text, ...extra }); if (L.types) p.set('type', L.types); return p; };
  // remember the filter in the address (back button keeps it), without reloading the page
  const remember = () => { const h = `#/list/${key}` + ((from || to || text) ? '?' + new URLSearchParams(Object.entries({ from, to, q: text }).filter(([, v]) => v)) : ''); if (location.hash !== h) history.replaceState(null, '', h); };
  const serverPages = () => verNum(S.serverVersion || '0') >= verNum('3.3.10') && !S.offlineBoot && online;
  function drawSum() { }   // the Entries / Net total / Balance bar was removed (3.3.10)
  function drawSumOld() {
    const n = total ? total.count : rows.length;
    const sum = total ? total.total : rows.reduce((a, r) => a + (r.type === L.types.split(',')[0] || !L.types ? 1 : -1) * r.total, 0);
    const due = total ? total.due : rows.filter(r => ['sale', 'purchase'].includes(r.type)).reduce((a, r) => a + r.total - r.paid, 0);
    const label = curRange() === 'all' ? 'All time' : curRange() === 'custom' ? `${fmtDate(from)} – ${fmtDate(to)}` : RANGES.find(x => x[0] === curRange())[1];
    $('#sum', page).innerHTML = `<div class="stat"><div class="l">Entries · ${esc(label)}${text ? ' · "' + esc(text) + '"' : ''}</div><div class="v">${n}</div></div>
      <div class="stat"><div class="l">${L.types.includes(',') ? 'Net total' : 'Total'}</div><div class="v">${money(sum)}</div></div>${due ? `<div class="stat a"><div class="l">Balance due</div><div class="v">${money(due)}</div></div>` : ''}`;
  }
  function drawRows() {
    $('#lst', page).innerHTML = rows.length ? (isPhone() ? txnCards(rows) : `<div class="card">${txnTable(rows, { user: can('view_all'), balance: ['sales', 'purchases'].includes(key) })}</div>`)
      : `<div class="card empty">${text ? `No bills match "${esc(text)}"${curRange() !== 'all' ? ' in these dates. <a href="#" id="allb">Search all dates</a>' : ''}` : curRange() === 'all' ? 'No entries yet' : `No entries in these dates. <a href="#" id="allb">Show all bills</a>`}</div>`;
    $('#allb', page) && ($('#allb', page).onclick = e => { e.preventDefault(); from = to = ''; reload(); });
    const n = total ? total.count : rows.length;
    $('#more', page).innerHTML = rows.length < n ? `<button class="btn o" id="lm">Load more (showing ${rows.length} of ${n})</button>` : rows.length > PAGE ? `<span class="small muted">All ${rows.length} shown</span>` : '';
    $('#lm', page) && ($('#lm', page).onclick = () => more().catch(fail));
  }
  async function fetchPage(offset, limit) {
    if (serverPages()) return api('/txns?' + params({ offset, limit }));
    const all = await api('/txns?' + params());            // older server or offline: all at once, then show in pages
    return all.slice(offset, offset + limit);
  }
  async function getTotal() {
    if (serverPages()) { try { return await api('/txns/summary?' + params()); } catch { } }
    const all = await api('/txns?' + params()); return { count: all.length, total: all.reduce((a, r) => a + (r.type === L.types.split(',')[0] || !L.types ? 1 : -1) * r.total, 0), due: all.filter(r => ['sale', 'purchase'].includes(r.type)).reduce((a, r) => a + r.total - r.paid, 0) };
  }
  let gen = 0;
  async function reload() {
    const my = ++gen; remember(); drawChips();
    $('#lst', page).innerHTML = '<div class="empty">Loading…</div>'; $('#more', page).innerHTML = '';
    const [r, t] = await Promise.all([fetchPage(0, PAGE), getTotal()]);
    if (my !== gen) return;
    rows = r; total = t; shown = rows.length; drawSum(); drawRows();
  }
  async function more() {
    if (busy) return; busy = true; $('#lm', page) && ($('#lm', page).textContent = 'Loading…');
    try { const r = await fetchPage(rows.length, PAGE); const seen = new Set(rows.map(x => x.id)); rows = rows.concat(r.filter(x => !seen.has(x.id))); shown = rows.length; drawRows(); }
    finally { busy = false; }
  }
  // live updates: refresh what is on screen (same number of rows), keep the scroll position
  let lastSig = '';
  const soft = async () => {
    if (page._refresh !== soft) return;
    const t = await getTotal();
    const grow = total && t ? Math.max(0, t.count - total.count) : 0;      // new bills arrived: keep what was loaded, add them on top
    const r = await fetchPage(0, Math.max(shown, PAGE) + grow);
    if (page._refresh !== soft) return;
    const sig = JSON.stringify([r, t]); if (sig === lastSig) return; lastSig = sig;
    rows = r; total = t; shown = rows.length; drawSum(); drawRows();
  };
  page._refresh = soft;
  $('#ftog', page).onclick = () => $('#rch', page).classList.toggle('open');
  $('#lst', page).addEventListener('click', e => cardClick(e));
  let tmr; $('#fq', page).addEventListener('input', e => { clearTimeout(tmr); tmr = setTimeout(() => { text = e.target.value.trim(); reload().catch(fail); }, 350); });
  $('#fq', page).addEventListener('keydown', e => { if (e.key === 'Enter') { clearTimeout(tmr); text = e.target.value.trim(); reload().catch(fail); } });
  await reload();
  lastSig = JSON.stringify([rows, total]);
}

// ---------- items ----------
async function pageItems(page) {
  await refreshLists();
  const s = S.settings, admin = can('items_edit'), showStock = can('see_stock'), cost = can('see_cost');
  const cats = [...new Set([...(s.categories || []), ...S.items.map(i => i.category).filter(Boolean)])];
  page.innerHTML = `<div class="ph"><h1>Items & Stock</h1>${admin ? '<button class="btn" id="add">+ Add Item</button>' : ''}</div>
    <div class="filters"><input id="fq" placeholder="Search name / code"><select id="fc"><option value="">All categories</option>${cats.map(c => `<option>${esc(c)}</option>`).join('')}</select>
    ${showStock ? '<label class="chk" style="margin:0"><input type="checkbox" id="fl"> Low stock only</label>' : ''}</div>
    <div class="card" id="lst"></div>`;
  let lastI = '';
  const draw = (soft) => {
    if (soft === true) { const sig = JSON.stringify(S.items); if (sig === lastI) return; lastI = sig; } else lastI = JSON.stringify(S.items);
    const qq = $('#fq').value.trim().toLowerCase(), c = $('#fc').value, low = $('#fl') && $('#fl').checked;
    const rows = S.items.filter(i => (!qq || i.name.toLowerCase().includes(qq) || (i.code || '').toLowerCase().includes(qq)) && (!c || i.category === c) && (!low || (!i.is_service && i.min_stock > 0 && i.stock <= i.min_stock)));
    $('#lst').innerHTML = rows.length ? `<div class="tw"><table><thead><tr><th>Item</th><th class="hide-m">Category</th>${showStock ? '<th class="n">Stock</th>' : ''}<th class="n">Sale price</th>${s.wholesale_enabled ? '<th class="n">Wholesale</th>' : ''}${cost ? '<th class="n hide-m">Purchase</th><th class="n hide-m">Stock value</th>' : ''}</tr></thead><tbody>
      ${rows.map(i => `<tr class="click" data-id="${i.id}"><td><b>${esc(i.name)}</b>${i.code ? ` <span class="small muted">${esc(i.code)}</span>` : ''}${i.needs_cost && cost ? ' <span class="badge a">Cost pending</span>' : ''}</td><td class="hide-m">${esc(i.category || '')}</td>
      ${showStock ? `<td class="n">${i.is_service ? '<span class="badge">Service</span>' : `<span class="badge ${i.min_stock > 0 && i.stock <= i.min_stock ? 'r' : i.stock > 0 ? 'g' : 'a'}">${num(i.stock)} ${esc(i.unit || '')}</span>`}</td>` : ''}
      <td class="n">${money(i.sale_price)}</td>${s.wholesale_enabled ? `<td class="n">${i.wholesale_price ? money(i.wholesale_price) : '-'}</td>` : ''}
      ${cost ? `<td class="n hide-m">${money(i.purchase_price)}</td><td class="n hide-m">${i.is_service ? '' : money(i.stock * i.purchase_price)}</td>` : ''}</tr>`).join('')}</tbody></table></div>` : '<div class="empty">No items. ' + (admin ? 'Click "+ Add Item" to start.' : '') + '</div>';
  };
  ['input', 'change'].forEach(ev => $('.filters', page).addEventListener(ev, () => draw()));
  const softI = async () => { await refreshLists(); if (page._refresh === softI) draw(true); };
  page._refresh = softI;
  $('#lst').addEventListener('click', e => { const tr = e.target.closest('tr[data-id]'); if (tr && admin) itemModal(S.items.find(i => i.id === tr.dataset.id), draw); });
  $('#add') && ($('#add').onclick = () => itemModal({}, draw));
  draw();
  if (admin && location.hash.includes('add=1')) itemModal({}, draw);
}
function itemModal(it, after) {
  const s = S.settings, isNew = !it.id;
  modal(isNew ? 'Add item' : 'Edit item', `<form class="mform">
    <div class="row"><label class="f" style="flex:2">Item name *<input name="name" required value="${esc(it.name || '')}" autocomplete="off"></label>
      <label class="f">Type<div class="seg" data-seg="svc"><button type="button" data-v="0" class="${it.is_service ? '' : 'on'}">Product</button><button type="button" data-v="1" class="${it.is_service ? 'on' : ''}">Service</button></div>
      <input type="checkbox" name="is_service" ${it.is_service ? 'checked' : ''} style="display:none"></label></div>
    <div class="row"><label class="f">Code / Barcode<input name="code" value="${esc(it.code || '')}" placeholder="Optional"></label>
    <label class="f">Category<input name="category" list="dl-cat" value="${esc(it.category || '')}"></label>
    <label class="f">Unit<input name="unit" list="dl-unit" value="${esc(it.unit || (s.units || ['pcs'])[0])}"></label></div>
    <datalist id="dl-cat">${(s.categories || []).map(c => `<option value="${esc(c)}">`).join('')}</datalist><datalist id="dl-unit">${(s.units || []).map(c => `<option value="${esc(c)}">`).join('')}</datalist>
    <div class="mtabs"><button type="button" class="mtab" data-t="price">Pricing</button><button type="button" class="mtab" data-t="stock" data-stock>Stock</button><button type="button" class="mtab" data-t="more">More details</button></div>
    <div class="mpanel" data-t="price">
      <div class="row"><label class="f">Sale price (retail)<input name="sale_price" type="number" step="any" value="${it.sale_price || ''}"></label>
      ${s.wholesale_enabled ? `<label class="f">Wholesale price<input name="wholesale_price" type="number" step="any" value="${it.wholesale_price || ''}"></label>` : ''}</div>
      <label class="f">Purchase price (cost)<input name="purchase_price" type="number" step="any" value="${it.purchase_price || ''}"></label>
      <p class="small muted" id="mgn" style="margin-top:-4px"></p></div>
    <div class="mpanel" data-t="stock">
      <div class="row">${isNew ? '<label class="f">Opening stock<input name="stock" type="number" step="any" value=""></label>' : `<div class="f"><span>Current stock</span><b style="font-size:18px">${num(it.stock)} ${esc(it.unit || '')}</b><span class="small muted">Change it with Adjust stock.</span></div>`}
      <label class="f">Low stock alert at<input name="min_stock" type="number" step="any" value="${it.min_stock || ''}"></label></div>
      <label class="f">Location (shelf / rack)<input name="location" value="${esc(it.location || '')}" placeholder="e.g. Shelf A, Rack 3"></label></div>
    <div class="mpanel" data-t="more">
      <label class="f">Description<textarea name="description" rows="2" placeholder="Model, colour, size...">${esc(it.description || '')}</textarea></label></div>
    <div class="actions mt">${isNew ? '<button type="button" class="btn o" data-sn>Save & New</button>' : ''}<button class="btn">Save</button>
    ${it.id ? `<button type="button" class="btn o" data-adj>Adjust stock</button><button type="button" class="btn o" data-his>History</button><button type="button" class="btn red" data-del>Delete</button>` : ''}
    <button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
    const f = $('form', el), show = formTabs(el), svc = $('[name=is_service]', f);
    const svcUI = () => { const st = $('[data-stock]', el); st.hidden = svc.checked; if (svc.checked && st.classList.contains('on')) show('price'); };
    $$('[data-seg=svc] button', el).forEach(btn => btn.onclick = () => { $$('[data-seg=svc] button', el).forEach(x => x.classList.toggle('on', x === btn)); svc.checked = btn.dataset.v === '1'; svcUI(); });
    const mgn = () => { const sp = Number($('[name=sale_price]', f).value) || 0, pp = Number($('[name=purchase_price]', f).value) || 0;
      $('#mgn', el).textContent = sp && pp ? `Profit per ${$('[name=unit]', f).value || 'unit'}: ${money(sp - pp)} (${Math.round((sp - pp) / sp * 100)}%)` : ''; };
    ['sale_price', 'purchase_price', 'unit'].forEach(n => $(`[name=${n}]`, f).addEventListener('input', mgn));
    svcUI(); mgn();
    $('[data-c]', el).onclick = close;
    const save = async (again) => {
      if (!f.reportValidity()) return;
      try {
        const b = formData(f);
        await api(it.id ? '/items/' + it.id : '/items', { method: it.id ? 'PUT' : 'POST', body: b });
        await refreshLists(); after && after();
        if (again) {
          toast(`${b.name} saved. Add the next item.`);
          const keep = { category: b.category, unit: b.unit, svc: svc.checked };
          f.reset(); $('[name=category]', f).value = keep.category; $('[name=unit]', f).value = keep.unit; svc.checked = keep.svc;
          $$('[data-seg=svc] button', el).forEach(x => x.classList.toggle('on', (x.dataset.v === '1') === keep.svc));
          svcUI(); mgn(); show('price'); $('[name=name]', f).focus();
        } else { close(); toast('Item saved'); }
      } catch (er) { fail(er); }
    };
    f.onsubmit = e => { e.preventDefault(); save(false); };
    $('[data-sn]', el) && ($('[data-sn]', el).onclick = () => save(true));
    if (!it.id) return;
    $('[data-del]', el).onclick = async () => { if (!(await confirmBox(`Delete ${it.name}? Old bills keep their lines.`))) return; try { await api('/items/' + it.id, { method: 'DELETE' }); await refreshLists(); close(); after && after(); } catch (er) { fail(er); } };
    $('[data-adj]', el).onclick = () => { close(); modal('Adjust stock: ' + it.name, `<p class="small muted">Current stock: <b>${num(it.stock)} ${esc(it.unit || '')}</b>. Use + to add (found, received free) or − to remove (damaged, lost, own use).</p>
      <form><label class="f">Quantity (+ / −)<input name="qty" type="number" step="any" required></label><label class="f">Reason<input name="note" placeholder="e.g. damaged, stock count correction"></label>
      <div class="actions"><button class="btn">Save</button></div></form>`, (el2, close2) => {
        $('form', el2).onsubmit = async e => { e.preventDefault(); try { await api(`/items/${it.id}/adjust`, { method: 'POST', body: formData(e.target) }); await refreshLists(); close2(); toast('Stock updated'); after && after(); } catch (er) { fail(er); } };
      }); };
    $('[data-his]', el).onclick = async () => {
      const h = await api(`/items/${it.id}/history`); close();
      modal('Stock history: ' + it.name, `<div class="tw"><table><thead><tr><th>Date</th><th>Entry</th><th>Party</th><th class="n">Qty</th></tr></thead><tbody>
        ${h.moves.map(m => `<tr><td>${fmtDate(m.date)}</td><td>${esc(m.label)} ${esc(m.number)}</td><td>${esc(m.party_name || '')}</td><td class="n ${m.change < 0 ? 'neg' : 'pos'}">${m.change > 0 ? '+' : ''}${num(m.change)}</td></tr>`).join('')}
        ${h.adj.map(a => `<tr><td>${fmtDate(a.date)}</td><td colspan="2">${esc(a.note)}</td><td class="n ${a.qty < 0 ? 'neg' : 'pos'}">${a.qty > 0 ? '+' : ''}${num(a.qty)}</td></tr>`).join('')}</tbody></table></div>
        <div class="actions mt"><button class="btn o" data-c>Close</button></div>`, (e2, c2) => { $('[data-c]', e2).onclick = c2; });
    };
  });
}

// ---------- parties ----------
async function pageParties(page, q) {
  await refreshLists();
  const tab = q.tab || 'all';
  const rec = S.parties.filter(p => p.balance > 0).reduce((a, p) => a + p.balance, 0), pay = -S.parties.filter(p => p.balance < 0).reduce((a, p) => a + p.balance, 0);
  page.innerHTML = `<div class="ph"><h1>Parties</h1><button class="btn" id="add">+ Add Party</button></div>
    ${can('reports') ? `<div class="stats"><div class="stat g"><div class="l">Total to receive</div><div class="v">${money(rec)}</div></div><div class="stat r"><div class="l">Total to pay</div><div class="v">${money(pay)}</div></div></div>` : ''}
    <div class="tabs">${[['all', 'All'], ['customer', 'Customers'], ['supplier', 'Suppliers'], ['receive', 'To receive'], ['pay', 'To pay']].map(([k, l]) => `<a href="#/parties?tab=${k}" class="${tab === k ? 'on' : ''}">${l}</a>`).join('')}</div>
    <div class="filters"><input id="fq" placeholder="Search name or phone" value="${esc(q.fq || '')}"></div><div class="card" id="lst"></div>`;
  const draw = () => {
    const qq = $('#fq').value.trim().toLowerCase();
    const rows = S.parties.filter(p => (tab === 'all' || (tab === 'receive' ? p.balance > 0 : tab === 'pay' ? p.balance < 0 : p.kind === tab || p.kind === 'both')) && (!qq || p.name.toLowerCase().includes(qq) || (p.phone || '').includes(qq)));
    $('#lst').innerHTML = rows.length ? `<div class="tw"><table><thead><tr><th>Name</th><th class="hide-m">Phone</th><th class="hide-m">Type</th><th class="n">Balance</th></tr></thead><tbody>
      ${rows.map(p => `<tr class="click" onclick="location.hash='#/party/${p.id}'"><td><b>${esc(p.name)}</b>${p.price_type === 'wholesale' ? ' <span class="badge">Wholesale</span>' : ''}</td><td class="hide-m">${esc(p.phone || '')}</td><td class="hide-m">${esc(p.kind)}</td><td class="n">${balBadge(p.balance)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No parties</div>';
  };
  $('#fq').addEventListener('input', draw);
  $('#add').onclick = () => partyModal({}, () => route());
  draw();
  const sigP = JSON.stringify(S.parties);
  const softP = async () => {
    await refreshLists();
    if (page._refresh !== softP || JSON.stringify(S.parties) === sigP) return;   // nothing changed
    const y = window.scrollY, fq = $('#fq', page).value;
    await pageParties(page, { ...q, fq, add: '' }); window.scrollTo(0, y);
  };
  page._refresh = softP;
  if (q.add) { history.replaceState(null, '', '#/parties'); partyModal({}, () => route()); }
}
// quick date ranges used by the party page and reports
function rangeOf(v) {
  const t = todayStr(), d = new Date(), iso = x => new Date(x - x.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
  if (v === 'today') return [t, t];
  if (v === 'yday') { const y = iso(new Date(d.getFullYear(), d.getMonth(), d.getDate() - 1)); return [y, y]; }
  if (v === 'month') return [monthStart(), t];
  if (v === 'lmonth') return [iso(new Date(d.getFullYear(), d.getMonth() - 1, 1)), iso(new Date(d.getFullYear(), d.getMonth(), 0))];
  if (v === '3month') return [iso(new Date(d.getFullYear(), d.getMonth() - 2, 1)), t];
  if (v === 'year') return [t.slice(0, 4) + '-01-01', t];
  if (v === 'all') return ['', ''];
  return null;
}
function rangeName(from, to) {
  for (const [k, l] of [['all', 'All time'], ['month', 'This month'], ['lmonth', 'Last month'], ['3month', 'Last 3 months'], ['year', 'This year'], ['today', 'Today']]) {
    const r = rangeOf(k); if (r[0] === (from || '') && r[1] === (to || '')) return k;
  }
  return 'custom';
}
function rangeChips(from, to, all = true) {
  const cur = rangeName(from, to);
  return `<div class="chips">${(all ? [['all', 'All time']] : []).concat([['month', 'This month'], ['lmonth', 'Last month'], ['3month', 'Last 3 months'], ['year', 'This year']])
    .map(([k, l]) => `<button type="button" class="chip ${cur === k ? 'on' : ''}" data-r="${k}">${l}</button>`).join('')}
    <span class="chip-dates ${cur === 'custom' ? 'on' : ''}"><input type="date" id="f1" value="${from}"><span>to</span><input type="date" id="f2" value="${to}"><button type="button" class="btn sm" id="fg">Show</button></span></div>`;
}
function wireChips(root, go) {
  $$('.chip[data-r]', root).forEach(b => b.onclick = () => { const r = rangeOf(b.dataset.r); go(r[0], r[1]); });
  $('#fg', root).onclick = () => go($('#f1', root).value, $('#f2', root).value);
}
// "work done" cards for a party (from the ledger's work summary)
function workCards(L) {
  const w = L.work || {}, c = (l, v, sub, cls = '') => `<div class="stat ${cls}"><div class="l">${l}</div><div class="v">${v}</div>${sub ? `<div class="small muted">${sub}</div>` : ''}</div>`;
  const bills = n => n ? `${n} bill${n > 1 ? 's' : ''}` : 'no bills';
  const out = [];
  if (w.sales || !w.purchases) out.push(c('Sold to them', money(w.sales), bills(w.sale_bills) + (w.sale_returns ? ` · returns ${money(w.sale_returns)}` : '')));
  if (w.purchases) out.push(c('Bought from them', money(w.purchases), bills(w.purchase_bills) + (w.purchase_returns ? ` · returns ${money(w.purchase_returns)}` : '')));
  out.push(c('Money received', money(w.received), 'cash / bank from them', 'g'));
  if (w.paid_out) out.push(c('Money paid', money(w.paid_out), 'to them', 'r'));
  out.push(c('Closing balance', money(Math.abs(L.closing)), L.closing > 0 ? 'they owe you' : L.closing < 0 ? 'you owe them' : 'settled', L.closing > 0 ? 'g' : L.closing < 0 ? 'r' : ''));
  return `<div class="stats work">${out.join('')}</div>
    <div class="small muted worknote">${w.entries ? `${w.entries} entries${w.first_date ? ` from ${fmtDate(w.first_date)} to ${fmtDate(w.last_date)}` : ''} · opening balance ${money(L.opening)}` : 'No entries in this period'}</div>`;
}
async function pageParty(page, id, q) {
  const from = q.from || '', to = q.to || '';
  const L = await api(`/parties/${id}/ledger?` + new URLSearchParams({ from, to }));
  const p = L.party;
  const bal = (await api('/parties/' + id)).balance;
  const sigL = JSON.stringify([L, bal]);
  const softL = async () => {
    const L2 = await api(`/parties/${id}/ledger?` + new URLSearchParams({ from, to })), b2 = (await api('/parties/' + id)).balance;
    if (page._refresh !== softL || JSON.stringify([L2, b2]) === sigL) return;     // nothing changed
    const y = window.scrollY; await pageParty(page, id, q); window.scrollTo(0, y);
  };
  page._refresh = softL;
  page.innerHTML = `<div class="ph"><h1>${esc(p.name)}</h1><div class="actions">
      ${canType('sale') ? `<a class="btn" href="#/new/sale?party=${p.id}">+ Sale</a>` : ''}${canType('payment_in') ? `<a class="btn g" href="#/new/payment_in?party=${p.id}">Receive Payment</a>` : ''}
      ${canType('purchase') ? `<a class="btn o" href="#/new/purchase?party=${p.id}">+ Purchase</a>` : ''}${canType('payment_out') ? `<a class="btn o" href="#/new/payment_out?party=${p.id}">💸 Cash Out</a>` : ''}${can('parties_edit') ? '<button class="btn o" id="ed">Edit</button>' : ''}</div></div>
    <div class="stats"><div class="stat ${bal > 0 ? 'g' : bal < 0 ? 'r' : ''}"><div class="l">${bal > 0 ? 'They owe you' : bal < 0 ? 'You owe them' : 'Balance'}</div><div class="v">${money(Math.abs(bal))}</div></div>
      <div class="stat"><div class="l">Phone</div><div class="v" style="font-size:16px">${esc(p.phone || '-')}</div><div class="small muted">${esc(p.address || '')}</div></div></div>
    <h3 class="sect">Work done with ${esc(p.name)}</h3>
    <div class="filters">${rangeChips(from, to)}</div>
    ${workCards(L)}
    <div class="filters"><button class="btn o sm" id="pr">🖨 Print statement</button>${p.phone ? '<button class="btn g sm" id="wa">WhatsApp reminder</button>' : ''}
      ${can('parties_edit') ? '<button class="btn red sm" id="dl" style="margin-left:auto">Delete party</button>' : ''}</div>
    <div class="card">${ledgerTable(L)}</div>
    <div id="phc"></div>`;
  photosCard($('#phc', page), { party_id: id, title: 'Photos & old records', empty: 'Keep pictures of old register pages, old bills or payment slips here.' });
  wireChips(page, (f, t) => { location.hash = `#/party/${id}?` + new URLSearchParams({ from: f, to: t }); });
  $('#pr').onclick = () => printHTML(statementHTML({ ...L, from, to }));
  $('#wa') && ($('#wa').onclick = () => whatsapp(p.phone, `Assalam o Alaikum ${p.name},\nYour account balance with ${S.settings.company_name} is ${money(Math.abs(bal))} ${bal >= 0 ? 'payable to us' : 'advance with us'} as of ${fmtDate(todayStr())}.\n${bal > 0 ? 'Kindly arrange the payment at your earliest.\n' : ''}\nThank you,\n${S.settings.company_name}${S.settings.company_phone ? '\n' + S.settings.company_phone : ''}`));
  $('#ed') && ($('#ed').onclick = () => partyModal(p, () => route()));
  $('#dl') && ($('#dl').onclick = async () => { if (!(await confirmBox(`Hide ${p.name} from the party list? Old entries stay in reports.`))) return; await api('/parties/' + id, { method: 'DELETE' }); await refreshLists(); location.hash = '#/parties'; });
}
function ledgerTable(L, plain) {
  const link = r => plain ? '' : ` class="click" onclick="location.hash='#/view/${r.id}'"`;
  return `<div class="tw"><table><thead><tr><th>Date</th><th>Entry</th><th class="n">Debit (+)</th><th class="n">Credit (−)</th><th class="n">Balance</th></tr></thead><tbody>
    <tr><td></td><td><i>Opening balance</i></td><td></td><td></td><td class="n">${num(L.opening)}</td></tr>
    ${L.rows.map(r => `<tr${link(r)}><td>${fmtDate(r.date)}</td><td>${esc(r.label)} ${esc(r.number)}${r.notes ? `<div class="small muted">${esc(r.notes)}</div>` : ''}${['sale', 'purchase', 'sale_return', 'purchase_return'].includes(r.type) && r.paid ? `<div class="small muted">Bill ${num(r.total)}, paid ${num(r.paid)}</div>` : ''}</td>
    <td class="n">${r.debit ? num(r.debit) : ''}</td><td class="n">${r.credit ? num(r.credit) : ''}</td><td class="n"><b>${num(r.balance)}</b></td></tr>`).join('')}
  </tbody><tfoot><tr><td></td><td>Closing balance</td><td></td><td></td><td class="n">${num(L.closing)} ${L.closing > 0 ? 'Dr' : L.closing < 0 ? 'Cr' : ''}</td></tr></tfoot></table></div>
  ${plain ? '' : `<div class="ledm"><div class="lh"><span>Entry</span><span>Amount</span><span>Balance</span></div>
    <div class="lr"><div><b>Opening balance</b></div><span></span><span class="${L.opening < 0 ? 'neg' : 'pos'}">${money(Math.abs(L.opening))}</span></div>
    ${L.rows.map(r => `<div class="lr click" onclick="location.hash='#/view/${r.id}'"><div><b>${esc(r.label)}</b><div class="small muted">${fmtDate(r.date)} · ${esc(r.number)}${['sale', 'purchase', 'sale_return', 'purchase_return'].includes(r.type) && r.paid ? ` · paid ${num(r.paid)}` : ''}</div></div>
      <span>${money(r.total)}</span><span class="${r.balance < 0 ? 'neg' : 'pos'}">${money(Math.abs(r.balance))}</span></div>`).join('')}
    <div class="lr tot"><div><b>Closing balance</b></div><span></span><span class="${L.closing < 0 ? 'neg' : 'pos'}">${money(Math.abs(L.closing))} ${L.closing > 0 ? 'Dr' : L.closing < 0 ? 'Cr' : ''}</span></div></div>`}
  <p class="small muted">Debit = amount the party owes you (sales on credit). Credit = payments received or purchases on credit. Positive balance means they owe you.</p>`;
}
function statementHTML(L) {
  const s = S.settings;
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Statement ${esc(L.party.name)}</title><style>@page{size:A4;margin:12mm}body{font-family:"Segoe UI",Arial,sans-serif;font-size:12.5px;color:#1d2731}
    h1{margin:0;color:#0f4c5c}table{width:100%;border-collapse:collapse;margin-top:12px}th{background:#0f4c5c;color:#fff;padding:6px;text-align:left}td{padding:6px;border-bottom:1px solid #ddd}.n{text-align:right}tfoot td{font-weight:bold}.small{font-size:11px;color:#777}.muted{color:#777}</style></head><body>
    <h1>${esc(s.company_name)}</h1><div>${esc([s.company_address, s.company_phone].filter(Boolean).join(' · '))}</div><hr>
    <h2 style="margin:6px 0">Account Statement: ${esc(L.party.name)}</h2><div>${esc(L.party.phone || '')} ${esc(L.party.address || '')}</div><div class="small">Period: ${L.from ? fmtDate(L.from) : 'Start'} to ${L.to ? fmtDate(L.to) : fmtDate(todayStr())} · Printed ${fmtDate(todayStr())}</div>
    ${statementSummary(L)}${ledgerTable(L, true)}</body></html>`;
}
function statementSummary(L) {
  const w = L.work || {}, r = (l, v) => `<tr><td>${l}</td><td class="n">${v}</td></tr>`;
  return `<table style="width:auto;min-width:320px">${w.sales ? r(`Sales (${w.sale_bills} bills)`, num(w.sales)) : ''}${w.sale_returns ? r('Sale returns', num(w.sale_returns)) : ''}
    ${w.purchases ? r(`Purchases (${w.purchase_bills} bills)`, num(w.purchases)) : ''}${w.purchase_returns ? r('Purchase returns', num(w.purchase_returns)) : ''}
    ${r('Money received', num(w.received))}${w.paid_out ? r('Money paid', num(w.paid_out)) : ''}${r('Opening balance', num(L.opening))}${r('<b>Closing balance</b>', `<b>${num(L.closing)} ${L.closing > 0 ? 'Dr' : L.closing < 0 ? 'Cr' : ''}</b>`)}</table>`;
}

// ---------- reports ----------
const REPORT_TABS = [['sales', 'Sale Report'], ['quick', 'Quick Sales (by day)'], ['purchases', 'Purchase Report'], ['daybook', 'Day Book'], ['expenses', 'Expense Report'],
  ['pnl', 'Profit & Loss'], ['partyprofit', 'Party Wise Profit'],
  ['statement', 'Party Statement'], ['byparty', 'Sale/Purchase by Party'], ['parties', 'All Party Balances'],
  ['stock', 'Stock Summary'], ['lowstock', 'Low Stock'], ['items', 'Item Wise Sale & Profit'],
  ['cash', 'Cash & Bank'], ['salesmen', 'Salesman Sale']];
const REPORT_GROUPS = [['Sale & purchase', ['sales', 'quick', 'purchases', 'daybook', 'expenses']], ['Profit', ['pnl', 'partyprofit']],
  ['Party reports', ['statement', 'byparty', 'parties']], ['Item / Stock reports', ['stock', 'lowstock', 'items']], ['Cash & staff', ['cash', 'salesmen']]];
const PROFIT_REPORTS = ['pnl', 'partyprofit'];
const repLabel = k => (REPORT_TABS.find(t => t[0] === k) || [k, k])[1];
const favReports = () => { try { return JSON.parse(store.get('sl_fav_reports') || '[]').filter(k => REPORT_TABS.some(t => t[0] === k)); } catch { return []; } };
function toggleFav(k) { const f = favReports(), i = f.indexOf(k); i < 0 ? f.push(k) : f.splice(i, 1); store.set('sl_fav_reports', JSON.stringify(f)); return i < 0; }
function starBtn(k) { const on = favReports().includes(k); return `<button type="button" class="star ${on ? 'on' : ''}" data-fav="${k}" title="${on ? 'Remove from favourites' : 'Add to favourites'}" aria-label="Favourite">${on ? '★' : '☆'}</button>`; }
function wireStars(root, redraw) {
  $$('[data-fav]', root).forEach(b => b.onclick = e => { e.preventDefault(); e.stopPropagation(); const on = toggleFav(b.dataset.fav); toast(on ? 'Added to favourites ⭐' : 'Removed from favourites'); redraw(); });
}
function reportsHome(page) {
  const draw = () => {
    const fav = favReports();
    const row = k => `<a class="rrow" href="#/reports/${k}"><span>${PROFIT_REPORTS.includes(k) && !S.profitOk ? '🔒 ' : ''}${esc(repLabel(k))}</span>${starBtn(k)}</a>`;
    page.innerHTML = `<div class="ph"><h1>Reports</h1></div>
      <input id="rsq" class="rsearch" placeholder="🔍 Search reports" autocomplete="off">
      <div class="rgroups">
        <div class="card rgroup fav"><h3>⭐ Favourites</h3>${fav.length ? fav.map(row).join('') : '<p class="small muted" style="margin:4px 0">Tap ☆ next to any report to pin it here.</p>'}</div>
        ${REPORT_GROUPS.map(([t, ks]) => `<div class="card rgroup"><h3>${t}</h3>${ks.map(row).join('')}</div>`).join('')}
      </div>`;
    wireStars(page, draw);
    $('#rsq').oninput = e => { const v = e.target.value.toLowerCase().trim();
      $$('.rgroup', page).forEach(g => { let any = false; $$('.rrow', g).forEach(r => { const m = !v || r.textContent.toLowerCase().includes(v); r.hidden = !m; any = any || m; }); g.hidden = !!v && !any; }); };
  };
  draw();
}
async function pageReports(page, name, q) {
  if (!can('reports')) throw new Error('You do not have access to reports');
  if (!S.reportsOk) return lockScreen(page, 'Reports');
  const from = q.from || monthStart(), to = q.to || todayStr();
  if (name === 'home') return reportsHome(page);
  if (!REPORT_TABS.some(t => t[0] === name)) { location.hash = '#/reports'; return; }
  const noDate = ['parties', 'stock', 'lowstock'].includes(name);
  if (name === 'statement' && !(S.parties || []).length) await refreshLists();
  page.innerHTML = `<div class="ph rhead"><a class="rback" href="#/reports">← All reports</a><h1>${esc(repLabel(name))}</h1><span id="rstar">${starBtn(name)}</span>
      <select id="rjump" class="no-print" title="Open another report"><option value="">Other reports…</option>${REPORT_GROUPS.map(([t, ks]) => `<optgroup label="${t}">${ks.map(k => `<option value="${k}">${esc(repLabel(k))}</option>`).join('')}</optgroup>`).join('')}</select></div>
    <div class="filters no-print">${noDate ? '<span class="muted small">As of today</span>' : `<select id="qp"><option value="">Quick range…</option><option value="today">Today</option><option value="yday">Yesterday</option><option value="month">This month</option><option value="lmonth">Last month</option><option value="year">This year</option><option value="all">All time</option></select>
      <input type="date" id="f1" value="${from}"> to <input type="date" id="f2" value="${to}"><button class="btn sm" id="fg">Show</button>`}
      ${name === 'statement' ? `<input id="spq" list="spl" placeholder="Select party…" value="${esc((S.parties.find(x => x.id === q.party) || {}).name || '')}" autocomplete="off"><datalist id="spl">${S.parties.map(x => `<option value="${esc(x.name)}">`).join('')}</datalist>` : ''}
      <button class="btn o sm" id="csv">Export Excel (CSV)</button><button class="btn o sm" id="prt">🖨 Print</button></div>
    <div id="rep"><div class="empty">Loading…</div></div>`;
  const go = (f, t) => { location.hash = `#/reports/${name}?from=${f}&to=${t}` + (q.party ? '&party=' + q.party : ''); };
  const drawStar = () => { $('#rstar').innerHTML = starBtn(name); wireStars($('#rstar'), drawStar); };
  drawStar();
  $('#rjump').onchange = e => { if (e.target.value) location.hash = `#/reports/${e.target.value}` + (noDate ? '' : `?from=${from}&to=${to}`); };
  if (name === 'statement') {
    const pick = () => { const v = $('#spq').value.trim().toLowerCase(), m = S.parties.find(x => x.name.toLowerCase() === v);
      if (m) location.hash = `#/reports/statement?from=${$('#f1').value}&to=${$('#f2').value}&party=${m.id}`; };
    $('#spq').onchange = pick; $('#spq').onkeydown = e => { if (e.key === 'Enter') pick(); };
  }
  if (!noDate) {
    $('#fg').onclick = () => go($('#f1').value, $('#f2').value);
    $('#qp').onchange = e => { const r = rangeOf(e.target.value); if (r) return go(r[0] || '2000-01-01', r[1] || todayStr());
      const t = todayStr(), d = new Date();
      const iso = x => new Date(x - x.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
      const v = e.target.value;
      if (v === 'today') go(t, t);
      if (v === 'yday') { const y = iso(new Date(d.getFullYear(), d.getMonth(), d.getDate() - 1)); go(y, y); }
      if (v === 'month') go(monthStart(), t);
      if (v === 'lmonth') go(iso(new Date(d.getFullYear(), d.getMonth() - 1, 1)), iso(new Date(d.getFullYear(), d.getMonth(), 0)));
      if (v === 'year') go(t.slice(0, 4) + '-01-01', t);
      if (v === 'all') go('2000-01-01', t);
    };
  }
  const el = $('#rep');
  if (PROFIT_REPORTS.includes(name) && !S.profitOk) {
    el.innerHTML = `<div class="card empty"><div style="font-size:40px">🔒</div><p>Profit reports are locked. Only the owner can see them with the profit code.</p></div>`;
    $('#csv').onclick = $('#prt').onclick = () => {}; return;
  }
  if (name === 'statement') {
    $('#prt').onclick = $('#csv').onclick = () => toast('Select a party first', true);
    if (!q.party) { el.innerHTML = `<div class="card empty"><div style="font-size:40px">📄</div><p>To see the statement in full detail, select a party above.</p></div>`; setTimeout(() => $('#spq') && $('#spq').focus(), 50); return; }
    const L = await api(`/parties/${q.party}/ledger?` + new URLSearchParams({ from, to }));
    el.innerHTML = `<div class="ph" style="margin:4px 0 8px"><h2 style="margin:0"><a href="#/party/${L.party.id}">${esc(L.party.name)}</a></h2><span class="muted small">${esc(L.party.phone || '')}</span></div>
      ${workCards(L)}<div class="card">${ledgerTable(L)}</div>`;
    $$('table', el).forEach(t => t.classList.add('rt'));
    $('#prt').onclick = () => printHTML(statementHTML({ ...L, from, to }));
    $('#csv').onclick = () => {
      const rows = [['Date', 'Entry', 'Debit (+)', 'Credit (-)', 'Balance'], ['', 'Opening balance', '', '', L.opening]]
        .concat(L.rows.map(r => [r.date, r.label + ' ' + r.number, r.debit || '', r.credit || '', r.balance]), [['', 'Closing balance', '', '', L.closing]]);
      saveFile(`statement-${L.party.name}-${from}-to-${to}.csv`.replace(/[^\w. -]/g, ''), '\ufeff' + rows.map(r => r.map(c => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\r\n'), 'text/csv');
    };
    return;
  }
  let R;
  try { R = await api(`/reports/${name === 'lowstock' ? 'stock' : name}?from=${from}&to=${to}`); }
  catch (e) {
    if (e.message === 'REPORTS_LOCKED') { S.reportsOk = false; S.profitOk = false; renderShell(); return route(); }
    if (e.message === 'PROFIT_LOCKED') { S.profitOk = false; return route(); }
    throw e;
  }
  const tbl = (cols, rows, foot) => rows.length ? `<div class="card"><div class="tw"><table class="rt"><thead><tr>${cols.map(c => `<th class="${c.n ? 'n' : ''}">${c.h}</th>`).join('')}</tr></thead><tbody>
    ${rows.map(r => `<tr${r.id && cols.link ? ` class="click" onclick="location.hash='${cols.link(r)}'"` : ''}>${cols.map(c => `<td class="${c.n ? 'n' : ''}">${c.f ? c.f(r) : esc(r[c.k] ?? '')}</td>`).join('')}</tr>`).join('')}</tbody>
    ${foot ? `<tfoot><tr>${foot.map((f, i) => `<td class="${cols[i] && cols[i].n ? 'n' : ''}">${f}</td>`).join('')}</tr></tfoot>` : ''}</table></div></div>` : '<div class="card empty">Nothing in this period</div>';
  const M = k => r => money(r[k]);
  const view = r => '#/view/' + r.id;
  if (name === 'pnl') {
    const line = (l, v, cls = '') => `<tr class="${cls}"><td>${l}</td><td class="n">${money(v)}</td></tr>`;
    el.innerHTML = `<div class="stats"><div class="stat"><div class="l">Net sales</div><div class="v">${money(R.net_sales)}</div></div><div class="stat"><div class="l">Gross profit</div><div class="v">${money(R.gross_profit)}</div></div>
      <div class="stat ${R.net_profit >= 0 ? 'g' : 'r'}"><div class="l">Net profit</div><div class="v">${money(R.net_profit)}</div></div></div>
      <div class="card" style="max-width:560px"><table class="rt">${line('Sales (without tax)', R.sales)}${line('Less: Sale returns', -R.sale_returns)}${line('<b>Net sales</b>', R.net_sales)}
      ${line('Less: Cost of goods sold', -R.cost_of_goods)}${line('<b>Gross profit</b>', R.gross_profit)}${line('Less: Expenses', -R.expenses)}
      <tfoot><tr><td>Net profit</td><td class="n ${R.net_profit >= 0 ? 'pos' : 'neg'}">${money(R.net_profit)}</td></tr></tfoot></table>
      <p class="small muted">Cost of goods uses each item's purchase price at the time of sale. For reference: purchases in this period ${money(R.purchases)}, purchase returns ${money(R.purchase_returns)}, ${esc(S.settings.tax_label || 'tax')} collected ${money(R.tax_collected)}.</p></div>`;
  } else if (name === 'sales' || name === 'purchases') {
    const cols = [{ h: 'Date', f: r => fmtDate(r.date) }, { h: 'No.', k: 'number' }, { h: 'Type', k: 'label' }, { h: 'Party', k: 'party_name' }, { h: 'By', k: 'user_name' }, { h: 'Total', n: 1, f: M('total') }, { h: 'Paid', n: 1, f: M('paid') }, { h: 'Unpaid', n: 1, f: M('balance') }];
    cols.link = view;
    el.innerHTML = tbl(cols, R.rows, ['Net', '', '', '', '', money(R.total), money(R.paid), money(R.balance)]);
  } else if (name === 'daybook') {
    const cols = [{ h: 'Date', f: r => fmtDate(r.date) }, { h: 'Entry', f: r => esc(r.label + ' ' + r.number) }, { h: 'Party', k: 'party_name' }, { h: 'Mode', k: 'payment_mode' }, { h: 'Amount', n: 1, f: M('total') }, { h: 'Money in', n: 1, f: r => r.cash > 0 ? money(r.cash) : '' }, { h: 'Money out', n: 1, f: r => r.cash < 0 ? money(-r.cash) : '' }];
    cols.link = view;
    const inn = R.rows.reduce((a, r) => a + Math.max(0, r.cash), 0), out = R.rows.reduce((a, r) => a + Math.max(0, -r.cash), 0);
    el.innerHTML = `<div class="stats"><div class="stat g"><div class="l">Money in</div><div class="v">${money(inn)}</div></div><div class="stat r"><div class="l">Money out</div><div class="v">${money(out)}</div></div><div class="stat"><div class="l">Net</div><div class="v">${money(inn - out)}</div></div></div>` + tbl(cols, R.rows, ['Total', '', '', '', '', money(inn), money(out)]);
  } else if (name === 'cash') {
    const op = R.opening_cash;
    el.innerHTML = `<div class="row" style="align-items:flex-start">${tbl([{ h: 'Account', k: 'mode' }, { h: 'Balance now', n: 1, f: r => money(r.balance + (r.mode === 'Cash' ? op : 0)) }], R.modes.length ? R.modes : [{ mode: 'Cash', balance: 0 }])}
      ${tbl([{ h: 'Account', k: 'mode' }, { h: 'In (period)', n: 1, f: M('cash_in') }, { h: 'Out (period)', n: 1, f: M('cash_out') }], R.period)}</div>
      <p class="small muted">Cash balance includes the opening cash of ${money(op)} set in Settings.</p>`;
  } else if (name === 'parties') {
    const cols = [{ h: 'Party', k: 'name' }, { h: 'Phone', k: 'phone' }, { h: 'Type', k: 'kind' }, { h: 'To receive', n: 1, f: r => r.balance > 0 ? money(r.balance) : '' }, { h: 'To pay', n: 1, f: r => r.balance < 0 ? money(-r.balance) : '' }];
    cols.link = r => '#/party/' + r.id;
    el.innerHTML = tbl(cols, R.rows.filter(r => r.balance), ['Total', '', '', money(R.receivable), money(R.payable)]);
  } else if (name === 'stock') {
    const cols = [{ h: 'Item', k: 'name' }, { h: 'Code', k: 'code' }, { h: 'Category', k: 'category' }, { h: 'Stock', n: 1, f: r => `<span class="${r.low ? 'neg' : ''}">${num(r.stock)} ${esc(r.unit || '')}</span>` }, { h: 'Cost', n: 1, f: r => r.purchase_price === null ? '-' : money(r.purchase_price) }, { h: 'Sale price', n: 1, f: M('sale_price') }, { h: 'Stock value', n: 1, f: r => r.value === null ? '-' : money(r.value) }];
    el.innerHTML = tbl(cols, R.rows, ['Total', '', '', '', '', '', R.totalValue === null ? '-' : money(R.totalValue)]);
  } else if (name === 'items') {
    const tq = R.rows.reduce((a, r) => a + r.amount, 0), tp = R.rows.reduce((a, r) => a + r.profit, 0);
    el.innerHTML = tbl([{ h: 'Item', k: 'name' }, { h: 'Qty sold', n: 1, f: r => num(r.qty) }, { h: 'Sale amount', n: 1, f: M('amount') }, { h: 'Profit', n: 1, f: r => r.profit === null ? '🔒' : `<span class="${r.profit < 0 ? 'neg' : ''}">${money(r.profit)}</span>` }], R.rows, ['Total', '', money(tq), R.profit_locked ? '🔒' : money(tp)]);
  } else if (name === 'expenses') {
    const cols = [{ h: 'Date', f: r => fmtDate(r.date) }, { h: 'No.', k: 'number' }, { h: 'Category', k: 'category' }, { h: 'Mode', k: 'payment_mode' }, { h: 'Notes', k: 'notes' }, { h: 'Amount', n: 1, f: M('total') }];
    cols.link = view;
    const tot = R.rows.reduce((a, r) => a + r.total, 0);
    el.innerHTML = tbl([{ h: 'Category', k: 'category' }, { h: 'Entries', n: 1, k: 'n' }, { h: 'Total', n: 1, f: M('total') }], R.byCategory, ['Total', '', money(tot)]) + tbl(cols, R.rows);
  } else if (name === 'quick') {
    // grouped by day: each day shows count, total and profit; tap a day to see every quick sale with its number and time
    const pl = R.profit_locked, days = [];
    for (const r of R.rows) { let d = days.find(x => x.date === r.date); if (!d) days.push(d = { date: r.date, rows: [], total: 0, profit: 0, qty: 0 });
      d.rows.push(r); d.total = r2(d.total + Number(r.total)); d.profit = r2(d.profit + (Number(r.profit) || 0)); d.qty = r2(d.qty + (Number(r.qty) || 0)); }
    const all = { n: R.rows.length, total: r2(days.reduce((a, d) => a + d.total, 0)), profit: r2(days.reduce((a, d) => a + d.profit, 0)) };
    const pf = v => pl ? '<span class="muted">🔒</span>' : `<b class="${v < 0 ? 'neg' : 'pos'}">${money(v)}</b>`;
    el.innerHTML = `<div class="stats"><div class="stat"><div class="l">⚡ Quick sales</div><div class="v">${all.n}</div></div>
        <div class="stat"><div class="l">Total sale</div><div class="v">${money(all.total)}</div></div>
        ${pl ? '<div class="stat lock" data-unlock><div class="l">🔒 Profit</div><div class="v" style="color:#9aa8b8">••••••</div><div class="small muted">Tap to enter code</div></div>'
          : `<div class="stat ${all.profit >= 0 ? 'g' : 'r'}"><div class="l">Profit</div><div class="v">${money(all.profit)}</div></div>`}</div>
      ${days.length ? `<div class="card"><div class="tw"><table class="rt qsday"><thead><tr><th>Day</th><th class="n">Sales</th><th class="n">Items</th><th class="n">Total</th><th class="n">Profit</th></tr></thead>
        ${days.map((d, i) => `<tbody><tr class="click dayrow" data-d="${i}"><td><b>${fmtDate(d.date)}</b> <span class="muted small">▸ show</span></td><td class="n">${d.rows.length}</td><td class="n">${num(d.qty)}</td><td class="n"><b>${money(d.total)}</b></td><td class="n">${pf(d.profit)}</td></tr></tbody>
          <tbody class="dayitems" data-d="${i}" hidden>${d.rows.map(r => `<tr class="click sub" onclick="location.hash='#/view/${r.id}'"><td>&nbsp;&nbsp;${esc(timeOf(r.made_at))} · <b>${esc(r.number)}</b><div class="small muted">&nbsp;&nbsp;${esc(r.items || '')}${r.user_name ? ' · by ' + esc(r.user_name) : ''}</div></td><td></td><td class="n">${num(r.qty)}</td><td class="n">${money(r.total)}</td><td class="n">${pf(Number(r.profit) || 0)}</td></tr>`).join('')}</tbody>`).join('')}
        <tfoot><tr><td>Total</td><td class="n">${all.n}</td><td></td><td class="n">${money(all.total)}</td><td class="n">${pf(all.profit)}</td></tr></tfoot></table></div></div>
        <p class="small muted">Tap a day to see each quick sale with its number and time. Profit = sale minus the purchase price of the items. Quick sales are also inside the Sale Report, Day Book and Profit & Loss.</p>`
        : '<div class="card empty">No quick sales in this period</div>'}`;
    $$('.dayrow', el).forEach(tr => tr.onclick = () => { const b = $(`.dayitems[data-d="${tr.dataset.d}"]`, el); b.hidden = !b.hidden; $('.muted.small', tr).textContent = b.hidden ? '▸ show' : '▾ hide'; });
    $$('[data-unlock]', el).forEach(x => x.onclick = () => unlockProfit());
    $('#csv').onclick = () => {
      const rows = [['Date', 'Time', 'Number', 'Items', 'Qty', 'Total', 'Profit', 'By']].concat(R.rows.map(r => [r.date, timeOf(r.made_at), r.number, r.items || '', r.qty, r.total, pl ? '' : r.profit, r.user_name || '']));
      saveFile(`quick-sales-${from}-to-${to}.csv`, '\ufeff' + rows.map(r => r.map(c => `"${String(c ?? '').replace(/"/g, '""')}"`).join(',')).join('\r\n'), 'text/csv');
    };
    $('#prt').onclick = () => { $$('.dayitems', el).forEach(b => b.hidden = false); window.print(); };
    return;
  } else if (name === 'partyprofit') {
    const sum = k => R.rows.reduce((a, r) => a + (Number(r[k]) || 0), 0), pct = (p, s) => s ? Math.round(p / s * 100) + '%' : '-';
    const cols = [{ h: 'Party', f: r => `${esc(r.name)}${r.phone ? `<div class="small muted">${esc(r.phone)}</div>` : ''}` }, { h: 'Bills', n: 1, k: 'bills' },
      { h: 'Net sale', n: 1, f: M('sales') }, { h: 'Cost of goods', n: 1, f: M('cost') },
      { h: 'Profit', n: 1, f: r => `<b class="${r.profit < 0 ? 'neg' : 'pos'}">${money(r.profit)}</b>` }, { h: 'Margin', n: 1, f: r => pct(r.profit, r.sales) }];
    cols.link = r => `#/reports/statement?from=${from}&to=${to}&party=${r.id}`;
    el.innerHTML = `<div class="stats"><div class="stat"><div class="l">Net sale to parties</div><div class="v">${money(sum('sales'))}</div></div>
      <div class="stat ${sum('profit') >= 0 ? 'g' : 'r'}"><div class="l">Profit from parties</div><div class="v">${money(sum('profit'))}</div></div>
      <div class="stat"><div class="l">Margin</div><div class="v">${pct(sum('profit'), sum('sales'))}</div></div></div>`
      + tbl(cols, R.rows, ['Total', sum('bills'), money(sum('sales')), money(sum('cost')), money(sum('profit')), pct(sum('profit'), sum('sales'))])
      + '<p class="small muted">Net sale is after bill discount and without tax; returns are taken off. Cost uses each item\'s purchase price at the time of sale. Cash sales without a party are not included. Tap a party for its statement.</p>';
  } else if (name === 'lowstock') {
    const rows = R.rows.filter(r => r.low || (r.stock <= 0));
    const cols = [{ h: 'Item', k: 'name' }, { h: 'Category', k: 'category' }, { h: 'In stock', n: 1, f: r => `<b class="neg">${num(r.stock)} ${esc(r.unit || '')}</b>` },
      { h: 'Alert at', n: 1, f: r => r.min_stock ? num(r.min_stock) : '-' }];
    el.innerHTML = (rows.length ? `<div class="stats"><div class="stat r"><div class="l">Items to re-order</div><div class="v">${rows.length}</div></div></div>` : '')
      + (rows.length ? tbl(cols, rows) : '<div class="card empty">✔ No item is low on stock</div>')
      + '<p class="small muted">Shows items at or below their "Low stock alert" level, and items with no stock left. Set the alert level in each item (Stock tab).</p>';
  } else if (name === 'byparty') {
    const sum = k => R.rows.reduce((a, r) => a + (Number(r[k]) || 0), 0);
    const cols = [{ h: 'Party', f: r => `${esc(r.name)}${r.phone ? `<div class="small muted">${esc(r.phone)}</div>` : ''}` }, { h: 'Bills', n: 1, f: r => r.sale_bills + r.purchase_bills },
      { h: 'Sold to them', n: 1, f: r => r.sales ? money(r.sales - r.sale_returns) : '' }, { h: 'Bought from them', n: 1, f: r => r.purchases ? money(r.purchases - r.purchase_returns) : '' },
      { h: 'Received', n: 1, f: r => r.received ? money(r.received) : '' }, { h: 'Paid', n: 1, f: r => r.paid_out ? money(r.paid_out) : '' },
      { h: 'Balance now', n: 1, f: r => r.balance ? `<span class="${r.balance > 0 ? 'pos' : 'neg'}">${money(Math.abs(r.balance))} ${r.balance > 0 ? 'Dr' : 'Cr'}</span>` : '0' }];
    cols.link = r => `#/reports/statement?from=${from}&to=${to}&party=${r.id}`;
    el.innerHTML = `<div class="stats"><div class="stat"><div class="l">Parties with business</div><div class="v">${R.rows.length}</div></div>
      <div class="stat"><div class="l">Net sale to parties</div><div class="v">${money(sum('sales') - sum('sale_returns'))}</div></div><div class="stat"><div class="l">Net purchase</div><div class="v">${money(sum('purchases') - sum('purchase_returns'))}</div></div>
      <div class="stat g"><div class="l">Received</div><div class="v">${money(sum('received'))}</div></div></div>`
      + tbl(cols, R.rows, ['Total', sum('sale_bills') + sum('purchase_bills'), money(sum('sales') - sum('sale_returns')), money(sum('purchases') - sum('purchase_returns')), money(sum('received')), money(sum('paid_out')), ''])
      + '<p class="small muted">Tap a party to open its full statement. Cash sales without a party are not included.</p>';
  } else if (name === 'salesmen') {
    el.innerHTML = tbl([{ h: 'Salesman', k: 'salesman' }, { h: 'Bills', n: 1, k: 'bills' }, { h: 'Sale total', n: 1, f: M('total') }, { h: 'Cash received', n: 1, f: M('received') }], R.rows);
  }
  $('#csv').onclick = () => {
    const tables = $$('table.rt', el); if (!tables.length) return toast('Nothing to export', true);
    const csv = tables.map(t => $$('tr', t).map(tr => $$('th,td', tr).map(c => `"${c.innerText.replace(/"/g, '""').replace(/\n/g, ' ')}"`).join(',')).join('\r\n')).join('\r\n\r\n');
    saveFile(`${name}-report-${from}-to-${to}.csv`, '\ufeff' + csv, 'text/csv');
  };
  $('#prt').onclick = () => {
    const label = repLabel(name);
    printHTML(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>${label}</title><style>body{font-family:Arial,sans-serif;font-size:12px}table{width:100%;border-collapse:collapse;margin-bottom:14px}th,td{border-bottom:1px solid #ddd;padding:5px;text-align:left}.n{text-align:right}.stats{display:flex;gap:20px;margin-bottom:10px}.stat .v{font-weight:bold;font-size:15px}.l{color:#666}.small{font-size:11px;color:#666}</style></head><body>
      <h2 style="margin:0">${esc(S.settings.company_name)}</h2><h3 style="margin:4px 0 10px">${label} ${noDate ? '(as of ' + fmtDate(todayStr()) + ')' : `(${fmtDate(from)} to ${fmtDate(to)})`}</h3>${el.innerHTML}</body></html>`);
  };
}

// ---------- settings ----------
function accessLabel(perms) {
  const same = (a, b) => a.length === b.length && a.every(x => b.includes(x));
  if (same(perms, S.permPresets.limited)) return '<span class="badge">Limited</span>';
  if (same(perms, S.permPresets.full)) return '<span class="badge a">Full</span>';
  return `<span class="badge">Custom (${perms.length})</span>`;
}
function userModal(u) {
  const perms = u ? u.perms : S.permPresets.limited;
  modal(u ? 'Access: ' + u.name : 'Add user', `<form>
    ${u ? '' : `<label class="f">Name<input name="name" required></label><div class="row"><label class="f">Username<input name="username" required autocapitalize="off"></label><label class="f">Password<input name="password" type="password" required minlength="6"></label></div>
    ${isAdmin() ? '<label class="chk"><input type="checkbox" name="owner"> Make this person an Owner (everything, including settings)</label>' : ''}`}
    <div class="actions" style="margin-bottom:10px"><button type="button" class="btn o sm" data-pre="limited">Limited access</button><button type="button" class="btn o sm" data-pre="full">Full access</button></div>
    <div class="permbox">${Object.entries(S.permList).map(([k, l]) => `<label class="chk"><input type="checkbox" data-perm="${k}" ${perms.includes(k) ? 'checked' : ''}> ${esc(l)}</label>`).join('')}</div>
    <p class="small muted">Reports and profit always need the reports code (once you set one), whatever is ticked here.</p>
    <div class="actions"><button class="btn">Save</button><button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
    $('[data-c]', el).onclick = close;
    $$('[data-pre]', el).forEach(b => b.onclick = () => { const set = S.permPresets[b.dataset.pre]; $$('[data-perm]', el).forEach(c => c.checked = set.includes(c.dataset.perm)); });
    $('form', el).onsubmit = async e => {
      e.preventDefault();
      const b = formData(e.target); b.perms = $$('[data-perm]', el).filter(c => c.checked).map(c => c.dataset.perm);
      if (b.owner) b.role = 'admin'; delete b.owner;
      try { await api(u ? '/users/' + u.id : '/users', { method: u ? 'PUT' : 'POST', body: b }); close(); toast('Saved. Changes apply on their next screen.'); route(); } catch (er) { fail(er); }
    };
  });
}
// ---------- settings sections + live bill preview (3.3.7) ----------
const SET_SECS = [['general', '🏪 General'], ['print', '🧾 Bill & print'], ['tax', '％ Tax'], ['users', '👥 Users & access'], ['backup', '💾 Backup'], ['system', '☁️ Cloud & app']];
function settingsSections(page) {
  const secOf = card => {
    const h = ($('h3', card) || {}).textContent || '';
    if (/Add a phone/.test(h)) return 'general';
    if (/Invoice & printing|Bill number/.test(h)) return 'print';
    if (/^Tax/.test(h)) return 'tax';
    if (/Your lists/.test(h)) return 'general';
    if (/Users|Reports code|recovery/i.test(h)) return 'users';
    if (/Backup/.test(h)) return 'backup';
    if (/Cloud|App version|Photo space/.test(h)) return 'system';
    return 'general';
  };
  $$('.card', page).forEach(c => c.dataset.sec = secOf(c));
  const form = $('#stf', page), saveRow = $('#stf > .actions', page);
  // live preview card, next to the print settings
  const prev = document.createElement('div'); prev.className = 'card'; prev.dataset.sec = 'print';
  prev.innerHTML = `<h3>👁️ Live preview <span class="small muted" style="font-weight:400">(sample bill, changes as you edit)</span></h3><div class="pvwrap"><iframe id="pvf" title="Bill preview"></iframe></div>`;
  const printCard = $$('.card', page).find(c => c.dataset.sec === 'print');
  printCard.after(prev);
  const draw = () => {
    const v = formData(form), sz = v.print_size === 'thermal' ? 'thermal' : 'a4';
    const tw = Number(v.thermal_width) || 58, taxOn = !!v.tax_enabled, rate = taxOn ? Number(v.tax_rate) || 0 : 0;
    const pre = ($('[data-prefix=sale]', page) || {}).value ?? 'INV-';
    const items = [{ name: 'Sample item A', qty: 2, unit: 'pcs', rate: 500, amount: 1000, disc_pct: 0 }, { name: 'Sample item B', qty: 1, unit: 'pcs', rate: 750, amount: 750, disc_pct: 0 }];
    const sub = 1750, tax = Math.round(sub * rate) / 100, total = sub + tax;
    const t = { type: 'sale', label: (S.types.sale || {}).label || 'Sale Invoice', number: pre + '101', date: todayStr(), party_id: 'sample', party_name: 'Sample Customer',
      party_phone: '0300 1234567', party_address: 'Main Bazar', items, subtotal: sub, discount: 0, tax_pct: rate, tax, total, paid: total - 500, payment_mode: 'Cash', party_balance: 2500, user_name: S.user.name };
    const keep = S.settings;
    S.settings = { ...keep, invoice_terms: v.invoice_terms, show_balance_on_invoice: !!v.show_balance_on_invoice, thermal_width: tw, tax_enabled: taxOn, tax_label: v.tax_label || keep.tax_label };
    let html; try { html = invoiceHTML(t, sz); } finally { S.settings = keep; }
    const f = $('#pvf', page); if (!f) return;
    f.className = sz === 'thermal' ? 'th' + tw : 'a4';
    f.srcdoc = html;
  };
  let tm; form.addEventListener('input', () => { clearTimeout(tm); tm = setTimeout(draw, 250); });
  form.addEventListener('change', draw);
  draw();
  // section menu: list on the left (PC) / buttons on top (phone)
  const nav = document.createElement('nav'); nav.className = 'setnav';
  nav.innerHTML = SET_SECS.filter(([k]) => $$(`[data-sec=${k}]`, page).length).map(([k, l]) => `<button type="button" data-s="${k}">${l}</button>`).join('');
  const body = document.createElement('div'); body.className = 'setbody';
  [...page.children].filter(x => !x.classList.contains('ph')).forEach(x => body.appendChild(x));
  const wrap = document.createElement('div'); wrap.className = 'setwrap'; wrap.append(nav, body); page.appendChild(wrap);
  const show = k => {
    S.setSec = k;
    $$('button', nav).forEach(b => b.classList.toggle('on', b.dataset.s === k));
    $$('[data-sec]', page).forEach(c => c.hidden = c.dataset.sec !== k);
    if (saveRow) saveRow.hidden = !['general', 'print', 'tax'].includes(k);
    if (k === 'print') draw();
  };
  $$('button', nav).forEach(b => b.onclick = () => { show(b.dataset.s); window.scrollTo(0, 0); });
  show(S.setSec && $(`[data-s=${S.setSec}]`, nav) ? S.setSec : 'general');
}
async function pageSettings(page) {
  if (!can('settings')) throw new Error('Settings are for the owner only');
  const s = S.settings;
  const users = await api('/users');
  const lines = a => (a || []).join('\n');
  page.innerHTML = `<div class="ph"><h1>Settings</h1></div>
  <form id="stf">
  <div class="card" style="display:flex;align-items:center;gap:14px;flex-wrap:wrap">${s.logo ? `<img src="${s.logo}" style="max-height:56px;max-width:110px">` : ''}<div style="flex:1;min-width:200px"><h3 style="margin:0">${esc(s.company_name || '')}</h3>
    <div class="small muted">${esc([s.company_address, s.company_phone].filter(Boolean).join(' · ') || 'No address or phone yet - add them so they print on bills')}</div></div><a class="btn" href="#/profile">✏️ Edit business profile & logo</a></div>
  <div class="card" style="display:flex;align-items:center;gap:14px;flex-wrap:wrap"><div style="flex:1;min-width:200px"><h3 style="margin:0">📱 Add a phone or computer</h3><div class="small muted">Show a QR code. The new device scans it, then the person logs in with their username and password.</div></div>
    <button type="button" class="btn a" id="adddev">Show QR code</button></div>
  <div class="card"><h3>Invoice & printing</h3>
    <div class="row"><label class="f">After "Save & Print"<select name="print_size"><option value="a4">A4 invoice (PDF / laser)</option><option value="thermal" ${String(s.print_size).startsWith('thermal') ? 'selected' : ''}>Receipt (thermal / Bluetooth / share)</option></select></label>
    <label class="f">Receipt paper width<select name="thermal_width"><option value="58">58 mm</option><option value="80" ${Number(s.thermal_width) === 80 ? 'selected' : ''}>80 mm</option></select></label>
    <label class="f">Opening cash in hand<input name="opening_cash" type="number" step="any" value="${s.opening_cash || 0}"></label></div>
    <label class="f">Terms / footer on invoice<textarea name="invoice_terms">${esc(s.invoice_terms)}</textarea></label>
    <label class="chk"><input type="checkbox" name="show_balance_on_invoice" ${s.show_balance_on_invoice ? 'checked' : ''}> Show party's total balance on invoices</label>
    <label class="chk"><input type="checkbox" name="wholesale_enabled" ${s.wholesale_enabled ? 'checked' : ''}> Use separate wholesale prices</label>
    <label class="chk"><input type="checkbox" name="update_purchase_price" ${s.update_purchase_price ? 'checked' : ''}> Update item cost to the latest purchase rate</label>
  </div>
  <div class="card"><h3>Tax</h3>
    <label class="chk"><input type="checkbox" name="tax_enabled" ${s.tax_enabled ? 'checked' : ''}> Add tax on invoices</label>
    <div class="row"><label class="f">Tax name<input name="tax_label" value="${esc(s.tax_label || 'GST')}"></label><label class="f">Default rate %<input name="tax_rate" type="number" step="any" value="${s.tax_rate || 0}"></label></div>
  </div>
  <div class="card"><h3>Your lists (one per line)</h3><div class="row">
    <label class="f">Item categories<textarea name="categories" rows="7">${esc(lines(s.categories))}</textarea></label>
    <label class="f">Units<textarea name="units" rows="7">${esc(lines(s.units))}</textarea></label>
    <label class="f">Expense categories<textarea name="expense_categories" rows="7">${esc(lines(s.expense_categories))}</textarea></label>
    <label class="f">Payment modes / accounts<textarea name="payment_modes" rows="7">${esc(lines(s.payment_modes))}</textarea></label></div>
  </div>
  <div class="card"><h3>Bill number prefixes</h3><div class="row">${Object.entries(S.types).map(([k, v]) => `<label class="f" style="min-width:120px">${esc(v.label)}<input data-prefix="${k}" value="${esc((s.prefixes || {})[k] ?? v.prefix)}"></label>`).join('')}</div></div>
  <div class="actions" style="margin-bottom:20px"><button class="btn a">Save settings</button></div>
  </form>
  <div class="card" id="ucard"><h3>Users & access</h3>
    <p class="small muted" style="margin-top:0"><b>Limited</b> = sale, estimate, receive payment (good for salesmen on mobile). <b>Full</b> = everything except settings. Or tick exactly what each person can do.</p>
    <div class="tw"><table><thead><tr><th>Name</th><th>Username</th><th>Access</th><th>Status</th><th></th></tr></thead><tbody>
    ${users.map(u => `<tr><td>${esc(u.name)}</td><td>${esc(u.username)}</td><td>${u.role === 'admin' ? '<span class="badge g">Owner</span>' : accessLabel(u.perms)}</td><td>${u.active ? '<span class="badge g">Active</span>' : '<span class="badge r">Disabled</span>'}</td>
    <td class="right">${u.role !== 'admin' ? `<button class="btn o sm" data-ed="${u.id}">Access</button> ` : ''}<button class="btn o sm" data-pw="${u.id}">Password</button> ${u.id !== S.user.id ? `<button class="btn o sm" data-tg="${u.id}" data-a="${u.active}">${u.active ? 'Disable' : 'Enable'}</button> <button class="btn red sm" data-del="${u.id}" data-nm="${esc(u.name)}">Delete</button>` : ''}</td></tr>`).join('')}</tbody></table></div>
    <p class="small muted" style="margin-top:6px">Forgot a login? Their <b>username</b> is in the table above - click <b>Password</b> to set them a new one. If they are no longer with you, click <b>Delete</b> to remove their login for good (their old bills stay, just without their name on them).</p>
    <button class="btn mt" id="au">+ Add user</button></div>
  ${isAdmin() ? `<div class="card"><h3>🔒 Reports code</h3>
    <p class="small muted" style="margin-top:0">${s.profit_code_set ? 'A reports code is set. The whole Reports section and all profit figures stay locked until someone enters it, owners included.' : 'No code set yet. Set a 4 to 8 digit code to lock the whole Reports section and profit figures for everyone until the code is entered.'}</p>
    <button class="btn" id="pcode">${s.profit_code_set ? 'Change / remove code' : 'Set reports code'}</button></div>
  <div class="card"><h3>🛟 Installer recovery</h3>
    <p class="small muted" style="margin-top:0">If the owner forgets the login, the installer sends a code on WhatsApp and the password is reset from the login screen.
      Shop ID: <b style="user-select:all">${esc(projectRef(CFG.url))}</b> · <span id="rcs"></span></p>
    <button class="btn o" id="rcode">Add installer recovery key</button></div>` : ''}
  <div class="card"><h3>Backup & restore</h3>
    <p class="small muted">Your data is stored in your Supabase project. The free Supabase plan has no automatic daily backups, so download a backup file every week and keep it on a USB or Google Drive. A backup from the old single-computer ShopLedger can also be restored here.</p>
    <div class="actions"><button class="btn" id="bk">⬇ Download backup</button><button class="btn g" id="bkd">☁️ Upload backup to Google Drive</button><label class="btn o">⬆ Restore from file<input type="file" id="rs" accept=".json" hidden></label></div>
    <p class="small mt">${BRIDGE ? '⭐ Make this phone the <b>main device</b> (Printer & This Device page) to save a backup automatically every 12 hours.' : '<b>Automatic backups every 12 hours on this PC</b> (into Google Drive if installed): <button class="btn o sm" id="pcb2">Set up</button>'}</p>
    ${isAdmin() ? '<p class="small mt" style="border-top:1px solid var(--line);padding-top:10px">Starting fresh after testing? <button class="btn red sm" id="rst">Clear all data</button></p>' : ''}
  </div>
  <div class="card"><h3>☁️ Cloud database & license</h3>
    <p class="small">Connected to Supabase project <b>${esc(projectRef(CFG.url))}</b>. Every phone and computer that connects with the same details and logs in sees the same live data.</p>
    <p class="small">License: <b>${esc((S.license || {}).n || '-')}</b>${(S.license || {}).e ? ' · valid till <b>' + fmtDate(S.license.e) + '</b>' : ' · no expiry'}</p>
    <p class="small muted">To add another device use <b>Add a phone or computer</b> at the top of this page.</p>
    <button class="btn o sm" id="cdb">Change database / license</button></div>
  <div class="card"><h3>📎 Photo space</h3><p class="small" id="phs">Checking…</p>
    <p class="small muted">Photos are kept in this shop's own cloud space (free: 1 GB, about 6,000 photos). They are not inside backup files.</p></div>
  <div class="card"><h3>⬆️ App version</h3>
    <p class="small">This app: <b>${esc(myVersion())}</b>${WEBAPP ? ' (web version, updates by itself)' : ''} · Shop server: <b>${esc(S.serverVersion || '-')}</b></p>
    <button class="btn o sm" id="cku">Check for updates</button></div>`;
  $('#cku').onclick = () => checkUpdate(true);
  api('/attach?stats=1').then(r => { $('#phs') && ($('#phs').innerHTML = `<b>${r.count}</b> photo${r.count == 1 ? '' : 's'} · <b>${kb(+r.bytes || 0)}</b> used of 1 GB (${Math.min(100, (+r.bytes || 0) / 1073741824 * 100).toFixed(1)}%)`); })
    .catch(e => { $('#phs') && ($('#phs').textContent = navigator.onLine ? 'Needs the server update (3.3.8).' : 'Needs internet.'); });
  settingsSections(page);
  $('#stf').onsubmit = async e => {
    e.preventDefault();
    const b = formData(e.target);
    for (const k of ['categories', 'units', 'expense_categories', 'payment_modes']) b[k] = b[k].split('\n').map(x => x.trim()).filter(Boolean);
    b.prefixes = Object.fromEntries($$('[data-prefix]').map(i => [i.dataset.prefix, i.value]));
    b.tax_rate = Number(b.tax_rate) || 0; b.opening_cash = Number(b.opening_cash) || 0; b.thermal_width = Number(b.thermal_width) || 58;
    try { S.settings = await api('/settings', { method: 'PUT', body: b }); toast('Settings saved'); renderShell(); route(); } catch (er) { fail(er); }
  };
  $('#au').onclick = () => userModal(null);
  $('#ucard').addEventListener('click', e => { const ed = e.target.closest('[data-ed]'); if (ed) userModal(users.find(u => u.id === ed.dataset.ed)); });
  $('#pcode') && ($('#pcode').onclick = () => modal('Reports code', `<form><label class="f">New reports code (4-8 digits, leave empty to remove)<input name="code" inputmode="numeric" pattern="[0-9]{4,8}" autocomplete="off"></label>
    <label class="f">Your login password (to confirm)<input name="password" type="password" required></label><div class="actions"><button class="btn">Save</button></div></form>`, (el, close) => {
    $('form', el).onsubmit = async ev => {
      ev.preventDefault();
      try { const r = await api('/profit/code', { method: 'PUT', body: formData(ev.target) }); S.settings.profit_code_set = !r.removed; S.profitOk = !!r.removed; S.reportsOk = !!r.removed; close(); toast(r.removed ? 'Reports code removed' : 'Reports code saved. Reports are now locked.'); renderShell(); route(); } catch (er) { fail(er); }
    };
  }));
  $('#ucard').addEventListener('click', async e => {
    const pw = e.target.closest('[data-pw]'), tg = e.target.closest('[data-tg]'), del = e.target.closest('[data-del]');
    if (pw) modal('New password', `<form><label class="f">Password<input name="password" type="password" required minlength="6"></label><div class="actions"><button class="btn">Save</button></div></form>`, (el, close) => {
      $('form', el).onsubmit = async ev => { ev.preventDefault(); try { await api('/users/' + pw.dataset.pw, { method: 'PUT', body: formData(ev.target) }); close(); toast('Password changed'); } catch (er) { fail(er); } };
    });
    if (tg) { try { await api('/users/' + tg.dataset.tg, { method: 'PUT', body: { active: tg.dataset.a === '1' ? 0 : 1 } }); route(); } catch (er) { fail(er); } }
    if (del) modal('Delete ' + del.dataset.nm + '?', `<p class="small">This removes <b>${esc(del.dataset.nm)}</b>'s login for good - they will not be able to log in again, and their username becomes free to reuse for someone new.
      Bills and entries they already made stay in your records, they just won't show their name anymore. This cannot be undone.</p>
      <div class="actions"><button class="btn red" data-go>Delete login</button><button type="button" class="btn o" data-c>Cancel</button></div>`, (el, close) => {
      $('[data-c]', el).onclick = close;
      $('[data-go]', el).onclick = async () => { try { await api('/users/' + del.dataset.del, { method: 'DELETE' }); close(); toast('Login deleted'); route(); } catch (er) { fail(er); } };
    });
  });
  $('#bk').onclick = async () => {
    try { const data = await api('/backup'); saveFile(`shopledger-backup-${todayStr()}.json`, JSON.stringify(data), 'application/json'); } catch (er) { fail(er); }
  };
  $('#cdb').onclick = () => renderConnect(null, null, true);
  $('#adddev').onclick = () => addDeviceModal();
  $('#bkd').onclick = () => backupToDrive().catch(fail);
  $('#pcb2') && ($('#pcb2').onclick = () => setupPcBackups().catch(fail));
  $('#rst') && ($('#rst').onclick = () => resetDataModal());
  if ($('#rcode')) {
    api('/recovery').then(r => { $('#rcs') && ($('#rcs').innerHTML = r.set ? (r.reset ? '<b class="pos">✔ Installer key added</b>' : '<b class="neg">Old key: add the new one from the latest License Maker</b>') : '<b class="neg">Not added yet</b>'); }).catch(() => {});
    $('#rcode').onclick = () => modal('Installer recovery key', `<form><p class="small" style="margin-top:0">Paste the <b>recovery setup key</b> from your License Maker, made for Shop ID <b>${esc(projectRef(CFG.url))}</b>. It starts with <b>SLR1.</b></p>
      <label class="f">Recovery setup key<textarea name="key" rows="3" required autocomplete="off"></textarea></label>
      <div class="actions"><button class="btn">Save</button><button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
      $('[data-c]', el).onclick = close;
      $('form', el).onsubmit = async ev => {
        ev.preventDefault();
        const rk = await checkRecoveryKey(formData(ev.target).key, CFG.url);
        if (!rk.ok) return toast(rk.why, true);
        try { await api('/recovery', { method: 'PUT', body: { r: rk.r, h: rk.h, x: rk.x } }); close(); toast('Installer recovery key saved ✔'); route(); } catch (er) { fail(er); }
      };
    });
  }

  $('#rs').onchange = async e => {
    const f = e.target.files[0]; if (!f) return;
    if (!(await confirmBox('Restoring will REPLACE all current data with the backup file. A copy of the current data is saved first. Continue?'))) return;
    try { await api('/restore', { method: 'POST', body: JSON.parse(await f.text()) }); toast('Restored ✔'); store.set('sl_cache', null); await refreshLists(); location.hash = '#/'; } catch (er) { fail(er); }
  };
}


// ---------- sell now, fix later ----------
function quickItem(name, done) {
  modal('New item', `<form><p class="small muted" style="margin-top:0">Sell it now. Add the purchase price and stock later from <b>Stock & Cost to Fix</b>; profit on this sale will be corrected then.</p>
    <label class="f">Item name<input name="name" required value="${esc(name)}"></label>
    <div class="row"><label class="f">Sale price<input name="sale_price" type="number" step="any" inputmode="decimal" required></label>
    <label class="f">Unit<input name="unit" list="dl-unit2" value="${esc((S.settings.units || ['pcs'])[0])}"></label></div>
    <datalist id="dl-unit2">${(S.settings.units || []).map(c => `<option value="${esc(c)}">`).join('')}</datalist>
    <div class="actions"><button class="btn">Add to bill</button><button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
    $('[data-c]', el).onclick = close;
    $('form', el).onsubmit = async e => {
      e.preventDefault();
      try { const it = await api('/items/quick', { method: 'POST', body: formData(e.target) }); close(); done(it); } catch (er) { fail(er); }
    };
  });
}
async function pageFix(page) {
  if (!can('items_edit')) throw new Error('You do not have permission to fix stock and cost');
  const d = await api('/fixups');
  page.innerHTML = `<div class="ph"><div style="flex:1"><h1>🛠️ Stock & Cost to Fix</h1><div class="sub">Items you sold before entering their stock or purchase price. Fix them here so stock and profit are correct.</div></div></div>
    <div class="card"><h3>Items</h3>${d.items.length ? `<div class="tw"><table><thead><tr><th>Item</th><th class="n">Stock now</th><th class="n">Sold without cost</th><th class="n">Purchase price</th><th></th></tr></thead><tbody>
      ${d.items.map(i => `<tr><td><b>${esc(i.name)}</b>${i.needs_cost ? ' <span class="badge a">Cost pending</span>' : ''}</td><td class="n"><span class="badge ${i.stock < 0 ? 'r' : 'g'}">${num(i.stock)} ${esc(i.unit || '')}</span></td>
      <td class="n">${i.zero_cost_qty ? num(i.zero_cost_qty) : '-'}</td><td class="n">${i.purchase_price ? money(i.purchase_price) : '<span class="neg">not set</span>'}</td><td class="right"><button class="btn sm" data-fix="${i.id}">Fix</button></td></tr>`).join('')}
      </tbody></table></div>` : '<div class="empty">✅ Nothing to fix. All items have stock and cost.</div>'}</div>
    <div class="card"><h3>One-time lines (not linked to any item)</h3>${d.loose.length ? `<div class="tw"><table><thead><tr><th>Name on bill</th><th class="n">Qty sold</th><th class="n">Sale amount</th><th class="n">Bills</th><th></th></tr></thead><tbody>
      ${d.loose.map((l, k) => `<tr><td><b>${esc(l.name)}</b></td><td class="n">${num(l.qty)}</td><td class="n">${money(l.amount)}</td><td class="n">${l.bills}</td><td class="right"><button class="btn sm" data-link="${k}">Link to item</button></td></tr>`).join('')}
      </tbody></table></div>` : '<div class="empty">No one-time lines</div>'}</div>`;
  page.querySelectorAll('[data-fix]').forEach(b => b.onclick = () => fixModal(d.items.find(i => i.id === b.dataset.fix)));
  page.querySelectorAll('[data-link]').forEach(b => b.onclick = () => linkModal(d.loose[Number(b.dataset.link)]));
}
function fixModal(i) {
  modal('Fix: ' + i.name, `<form>
    <label class="f">Purchase price (cost per ${esc(i.unit || 'unit')})<input name="purchase_price" type="number" step="any" inputmode="decimal" value="${i.purchase_price || ''}"></label>
    ${i.zero_cost_qty ? `<label class="chk"><input type="checkbox" name="update_past" checked> Also use this cost for the ${num(i.zero_cost_qty)} ${esc(i.unit || '')} already sold (corrects profit)</label>` : ''}
    <div class="row"><label class="f">Stock received (add)<input name="add_stock" type="number" step="any" inputmode="decimal" placeholder="e.g. 50"></label>
    <label class="f">Or set counted stock to<input name="set_stock" type="number" step="any" inputmode="decimal" placeholder="now ${num(i.stock)}"></label></div>
    <p class="small muted">Stock now: <b>${num(i.stock)}</b>. If you bought it from a supplier on credit, record a Purchase bill instead of "stock received" so the supplier balance is right.</p>
    <div class="actions"><button class="btn">Save</button><button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
    $('[data-c]', el).onclick = close;
    $('form', el).onsubmit = async e => {
      e.preventDefault();
      const b = formData(e.target);
      if (b.add_stock && b.set_stock) return toast('Use either "stock received" or "counted stock", not both', true);
      try { const r = await api(`/items/${i.id}/fix`, { method: 'POST', body: b }); close(); toast('Saved' + (r.updated_lines ? ` · profit corrected on ${r.updated_lines} bill lines` : '')); await refreshLists(); route(); } catch (er) { fail(er); }
    };
  });
}
function linkModal(l) {
  const opts = S.items.filter(i => !i.is_service).map(i => `<option value="${i.id}">${esc(i.name)}</option>`).join('');
  modal('Link "' + l.name + '"', `<form>
    <label class="f">Link these sales to<select name="item_id"><option value="">➕ Create a new item</option>${opts}</select></label>
    <div id="nw"><label class="f">New item name<input name="new_name" value="${esc(l.name)}"></label><label class="f">Sale price<input name="sale_price" type="number" step="any" value="${r2(l.amount / l.qty)}"></label></div>
    <label class="f">Purchase price (cost per unit)<input name="purchase_price" type="number" step="any" inputmode="decimal"></label>
    <p class="small muted">${num(l.qty)} sold on ${l.bills} bill(s) will be taken out of this item's stock and their profit will use this cost.</p>
    <div class="actions"><button class="btn">Link</button><button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
    $('[data-c]', el).onclick = close;
    $('[name=item_id]', el).onchange = e => { $('#nw', el).style.display = e.target.value ? 'none' : ''; };
    $('form', el).onsubmit = async e => {
      e.preventDefault();
      try { const r = await api('/fixups/link', { method: 'POST', body: { ...formData(e.target), name: l.name } }); close(); toast(`Linked ${r.linked} line(s)`); await refreshLists(); route(); } catch (er) { fail(er); }
    };
  });
}

// ---------- receipts: Bluetooth, print phones, image & PDF ----------
const BT = { ok: () => !!(BRIDGE && typeof BRIDGE.btPrint === 'function'), share: () => !!(BRIDGE && typeof BRIDGE.shareFile === 'function') };
const deviceName = () => store.get('sl_device_name') || (BRIDGE ? 'Phone' : 'Computer');
const receiptWidth = () => Number(store.get('sl_width') || S.settings.thermal_width || 58);
const receiptSize = () => receiptWidth() === 80 ? 'thermal80' : 'thermal58';

function escposReceipt(t, width) {
  const cols = width === 80 ? 48 : 32, s = S.settings, out = [];
  const asc = x => String(x ?? '').normalize('NFKD').replace(/[^\x20-\x7E]/g, '');
  const push = (...b) => out.push(...b);
  const text = x => { for (const ch of asc(x)) out.push(ch.charCodeAt(0)); };
  const line = (x = '') => { text(x); push(10); };
  const align = n => push(27, 97, n), bold = on => push(27, 69, on ? 1 : 0), big = (on, tall) => push(29, 33, on ? (tall ? 0x01 : 0x11) : 0);
  const lr = (l, r) => { l = asc(l); r = asc(r); const sp = cols - l.length - r.length; return sp >= 1 ? l + ' '.repeat(sp) + r : l.slice(0, Math.max(0, cols - r.length - 1)) + ' ' + r; };
  const wrap = x => { x = asc(x); const res = []; while (x.length > cols) { let k = x.lastIndexOf(' ', cols); if (k < cols / 2) k = cols; res.push(x.slice(0, k)); x = x.slice(k).trimStart(); } res.push(x); return res; };
  const dash = () => line('-'.repeat(cols));
  const n = v => num(v), cur = s.currency || 'Rs';
  push(27, 64); align(1); bold(true); if (asc(s.company_name).length <= cols / 2) big(true);
  wrap(s.company_name || '').forEach(line); big(false); bold(false);
  if (s.company_tagline) wrap(s.company_tagline).forEach(line);
  [s.company_address, s.company_phone].filter(Boolean).forEach(x => wrap(x).forEach(line));
  align(0); dash();
  bold(true); line(lr(t.label, t.number)); bold(false);
  line('Date: ' + fmtDate(t.date));
  if (t.party_name) wrap((t.type === 'expense' ? '' : 'Party: ') + t.party_name).forEach(line);
  dash();
  if (t.items && t.items.length) {
    t.items.forEach(i => { wrap(i.name).forEach(line); line(lr(`  ${n(i.qty)} x ${n(i.rate)}${i.disc_pct ? ' -' + n(i.disc_pct) + '%' : ''}`, n(i.amount))); });
    dash();
    line(lr('Subtotal', n(t.subtotal)));
    if (t.discount) line(lr('Discount', '-' + n(t.discount)));
    if (t.tax) line(lr(`${s.tax_label || 'Tax'} ${n(t.tax_pct)}%`, n(t.tax)));
    bold(true); big(true, true); line(lr('TOTAL', cur + ' ' + n(t.total))); big(false); bold(false);
    if (!['estimate', 'sale_order'].includes(t.type)) { line(lr(`Paid (${t.payment_mode})`, n(t.paid))); if (t.total - t.paid > 0) { bold(true); line(lr('Balance', n(t.total - t.paid))); bold(false); } }
  } else {
    bold(true); line(lr('Amount', cur + ' ' + n(t.total))); bold(false); line(lr('Mode', t.payment_mode));
  }
  if (t.party_id && s.show_balance_on_invoice && t.party_balance !== null && t.party_balance !== undefined) line(lr('Account balance', n(t.party_balance)));
  if (t.notes) { dash(); wrap(t.notes).forEach(line); }
  dash(); align(1); wrap(s.invoice_terms || 'Thank you!').forEach(line); line('By ' + (t.user_name || ''));
  push(27, 100, 4); push(29, 86, 66, 0);
  let bin = ''; for (let k = 0; k < out.length; k++) bin += String.fromCharCode(out[k]);
  return btoa(bin);
}

function loadScript(src) {
  return new Promise((res, rej) => { if ([...document.scripts].some(x => x.src.endsWith(src))) return res(); const el = document.createElement('script'); el.src = src; el.onload = res; el.onerror = () => rej(new Error('Could not load ' + src)); document.head.appendChild(el); });
}
async function receiptCanvas(t, size) {
  await loadScript('html2canvas.min.js');
  const px = size === 'thermal80' ? 300 : 220;
  const f = document.createElement('iframe');
  f.style.cssText = `position:fixed;left:-10000px;top:0;width:${px}px;height:2000px;border:0;background:#fff`;
  document.body.appendChild(f);
  await new Promise(r => { f.onload = r; f.srcdoc = invoiceHTML(t, size); });
  await new Promise(r => setTimeout(r, 120));
  const doc = f.contentDocument, wrap = doc.createElement('div');
  while (doc.body.firstChild) wrap.appendChild(doc.body.firstChild);
  doc.body.appendChild(wrap);
  doc.body.style.margin = '0'; doc.body.style.width = px + 'px';
  wrap.style.cssText = 'padding:10px 8px;background:#fff';
  try { return await window.html2canvas(wrap, { scale: 3, backgroundColor: '#ffffff', windowWidth: px, logging: false }); }
  finally { f.remove(); }
}
function b64ToBytes(b64) { const bin = atob(b64), a = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; }
function bytesToB64(a) { let s = ''; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); }
function jpegToPdf(jpeg, wPx, hPx, widthMm) {
  const W = widthMm * 72 / 25.4, H = W * hPx / wPx, enc = new TextEncoder(), parts = [], offs = [];
  let len = 0;
  const add = x => { const b = typeof x === 'string' ? enc.encode(x) : x; parts.push(b); len += b.length; };
  const obj = (n, body) => { offs[n] = len; add(`${n} 0 obj\n`); body(); add('\nendobj\n'); };
  const content = `q ${W.toFixed(2)} 0 0 ${H.toFixed(2)} 0 0 cm /Im0 Do Q`;
  add('%PDF-1.4\n');
  obj(1, () => add('<< /Type /Catalog /Pages 2 0 R >>'));
  obj(2, () => add('<< /Type /Pages /Kids [3 0 R] /Count 1 >>'));
  obj(3, () => add(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W.toFixed(2)} ${H.toFixed(2)}] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>`));
  obj(4, () => { add(`<< /Type /XObject /Subtype /Image /Width ${wPx} /Height ${hPx} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.length} >>\nstream\n`); add(jpeg); add('\nendstream'); });
  obj(5, () => add(`<< /Length ${content.length} >>\nstream\n${content}\nendstream`));
  const xref = len;
  add(`xref\n0 6\n0000000000 65535 f \n${[1, 2, 3, 4, 5].map(n => String(offs[n]).padStart(10, '0') + ' 00000 n \n').join('')}trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`);
  const out = new Uint8Array(len); let p = 0; for (const b of parts) { out.set(b, p); p += b.length; }
  return out;
}
async function shareBytes(bytes, name, mime) {
  if (BT.share()) { BRIDGE.shareFile(bytesToB64(bytes), name, mime); return; }
  const file = new File([bytes], name, { type: mime });
  if (navigator.canShare && navigator.canShare({ files: [file] })) { try { await navigator.share({ files: [file], title: name }); return; } catch (e) { if (e.name === 'AbortError') return; } }
  const a = document.createElement('a'); a.href = URL.createObjectURL(file); a.download = name; a.click();
  toast('Saved to your Downloads: ' + name);
}
async function shareReceipt(t, kind, size) {
  toast('Preparing ' + (kind === 'pdf' ? 'PDF' : 'image') + '…');
  const c = await receiptCanvas(t, size);
  const name = `${t.number}-${(t.party_name || 'receipt').replace(/[^\w]+/g, '_')}`.slice(0, 60);
  if (kind === 'png') return shareBytes(b64ToBytes(c.toDataURL('image/png').split(',')[1]), name + '.png', 'image/png');
  const jpeg = b64ToBytes(c.toDataURL('image/jpeg', 0.92).split(',')[1]);
  return shareBytes(jpegToPdf(jpeg, c.width, c.height, size === 'thermal80' ? 80 : 58), name + '.pdf', 'application/pdf');
}
function btPrinter() { try { return JSON.parse(store.get('sl_bt') || 'null'); } catch { return null; } }
async function btPrintTxn(t) {
  if (!BT.ok()) return toast('Bluetooth printing works in the ShopLedger Android app', true);
  const p = btPrinter();
  if (!p) { toast('Choose your Bluetooth printer first'); location.hash = '#/device'; return false; }
  toast('Printing on ' + p.name + '…');
  const r = BRIDGE.btPrint(p.address, await receiptBytes(t));
  if (r === 'OK') { toast('Printed ✔'); return true; }
  if (r === 'PERMISSION') { toast('Allow "Nearby devices" for ShopLedger, then try again', true); return false; }
  toast('Printer error: ' + r + '. Is the printer on and paired?', true); return false;
}
async function thermalModal(t, opts = {}) {
  let size = receiptSize();
  const stations = await api('/print/stations').catch(() => []);
  const others = stations.filter(x => x.id !== deviceId());
  modal((opts.incoming ? '📥 Print request · ' : 'Receipt · ') + t.number, `
    ${opts.incoming ? `<p class="small muted" style="margin-top:0">Sent from another device${opts.from ? ' by ' + esc(opts.from) : ''}.</p>` : ''}
    <div class="pgrid"><iframe id="rp"></iframe><div class="pbtns">
      ${BT.ok() ? '<button class="btn a" data-a="bt">🔵 Print on Bluetooth printer</button>' : SERIAL.ok() ? '<button class="btn a" data-a="serial">🧾 Print on thermal printer</button><button class="btn o" data-a="here">🖨 Other printer (Windows)…</button>' : '<button class="btn a" data-a="here">🖨 Print on this device</button>'}
      ${others.map(x => `<button class="btn" data-a="send" data-st="${esc(x.id)}">📲 Print on ${esc(x.name)}</button>`).join('')}

      ${IOS && !BT.ok() ? `<button class="btn a" data-a="png">🖨 Print / share picture</button><p class="small muted" style="margin:-4px 0 4px">iPhone: tap this, then choose your <b>printer's app</b> in the share list to print on the Bluetooth printer.</p>` : '<button class="btn o" data-a="png">🖼 Share as image</button>'}
      <button class="btn o" data-a="pdf">📄 Share as PDF</button>
      ${t.party_phone ? '<button class="btn o" data-a="wa">💬 WhatsApp message</button>' : ''}
      ${BT.ok() ? '<button class="btn o" data-a="here">🖨 Other printer…</button>' : ''}
      <label class="small muted">Paper <select id="rw"><option value="58">58 mm</option><option value="80" ${size === 'thermal80' ? 'selected' : ''}>80 mm</option></select></label>
      <button class="btn o" data-a="close">Close</button>
    </div></div>`, (el, close) => {
    const draw = () => { $('#rp', el).srcdoc = invoiceHTML(t, size); };
    draw();
    $('#rw', el).onchange = e => { size = e.target.value === '80' ? 'thermal80' : 'thermal58'; store.set('sl_width', e.target.value); draw(); };
    el.addEventListener('click', async e => {
      const b = e.target.closest('[data-a]'); if (!b) return;
      const a = b.dataset.a;
      try {
        if (a === 'close') close();
        if (a === 'bt') { if (await btPrintTxn(t) && opts.incoming) close(); }
        if (a === 'here') printHTML(invoiceHTML(t, size));
        if (a === 'serial') await serialPrintTxn(t, false);
        if (a === 'send') { const r = await api('/print/jobs', { method: 'POST', body: { txn_id: t.id, size, station: b.dataset.st } }); toast('Sent to ' + r.station); }
        if (a === 'png' || a === 'pdf') await shareReceipt(t, a, size);
        if (a === 'wa') whatsapp(t.party_phone, txnMessage(t));
      } catch (er) { fail(er); }
    });
  });
  if (opts.incoming && opts.auto && BT.ok() && btPrinter()) btPrintTxn(t);
}
// print station: this device receives receipts sent from other devices
let stationBusy = false;
async function pollStation() {
  if (!S.user || store.get('sl_station') !== '1' || stationBusy || $('.modal-bg') || !online) return;
  stationBusy = true;
  try {
    const r = await api('/print/station', { method: 'POST', body: { id: deviceId(), name: deviceName() } });
    if (r.job) thermalModal(r.job.txn, { incoming: true, auto: store.get('sl_autoprint') === '1', from: r.job.txn.user_name });
  } catch {} finally { stationBusy = false; }
}
setInterval(pollStation, 4000);

async function runNetTest(out) {
  if (!CFG || !CFG.url) return;
  const host = new URL(CFG.url).hostname, lines = [];
  const show = () => { out.textContent = lines.join('\n'); };
  lines.push('App ' + (BRIDGE ? 'Android' : WEBAPP ? (IOS ? 'iPhone web' : 'Web') : 'PC') + ' · ' + (navigator.onLine ? 'phone says online' : 'phone says OFFLINE') + ' · ' + new Date().toLocaleTimeString());
  lines.push('Testing ' + host + ' ...'); show();
  const t0 = Date.now();
  try { const r = await nativeFetch('https://' + host + '/auth/v1/health', { headers: { apikey: CFG.key } }); lines.push('App direct: OK (HTTP ' + r.status + ', ' + (Date.now() - t0) + ' ms)'); }
  catch (e) { lines.push('App direct: FAILED ' + (e.name || '') + ' ' + e.message + ' (' + (Date.now() - t0) + ' ms)'); }
  show();
  lines.push('Backup route in use: ' + (Date.now() < NETFB.until ? 'yes' : 'no'));
  if (BRIDGE && BRIDGE.netTest) {
    lines.push('Checking phone routes...'); show();
    await new Promise(res => { const id = 't' + Date.now(); window.__slNetTest = (i, txt) => { if (i !== id) return; lines.pop(); lines.push(txt.trim()); res(); }; BRIDGE.netTest(id, host); setTimeout(res, 40000); });
  } else if (BRIDGE) lines.push('(This app version has no backup route - update the APK)');
  show();
}
async function pageDevice(page) {
  const p = btPrinter();
  page.innerHTML = `<div class="ph"><div style="flex:1"><h1>🖨️ Printer & This Device</h1><div class="sub">These settings are saved on this device only.</div></div></div>
    <div class="card" style="max-width:640px"><h3>This device</h3>
      <label class="f">Device name (shown to others)<input id="dn" value="${esc(deviceName())}" placeholder="e.g. Counter phone"></label>
      <label class="f">Receipt paper width<select id="dw"><option value="58">58 mm (2 inch)</option><option value="80" ${receiptWidth() === 80 ? 'selected' : ''}>80 mm (3 inch)</option></select></label></div>
    <div class="card" style="max-width:640px"><h3>🌐 Connection test</h3>
      <p class="small muted" style="margin-top:0">Shows "Offline" on mobile data? Run this and send a screenshot to support.</p>
      <button class="btn o sm" id="nt">Run connection test</button><pre id="ntr" class="small" style="white-space:pre-wrap;margin:8px 0 0"></pre></div>
    <div class="card" style="max-width:640px"><h3>⭐ Main device</h3>
      <p class="small muted" style="margin-top:0">The main device is the shop's main PC or phone. It shows the QR code to add other devices, and (for the owner) keeps automatic backups every 12 hours. You can choose a PC or a phone, whichever the shop uses most.</p>
      <label class="chk"><input type="checkbox" id="md" ${isMainDevice() ? 'checked' : ''}> This is the main device</label>
      ${isAdmin() ? (BRIDGE ? '<p class="small muted">On a phone, backups are saved to <b>Downloads/ShopLedger</b> every 12 hours while the app is used.</p>' : '<button class="btn o sm" id="pcb">Set up automatic backups on this PC</button>') : ''}</div>
    <div class="card" style="max-width:640px"><h3>🧾 Receipt print style</h3>
      <label class="f">Print as<select id="pm"><option value="image">Picture - with logo, exact layout (recommended)</option><option value="text" ${printMode() === 'text' ? 'selected' : ''}>Text - fastest, for very old printers</option></select></label>
      ${SERIAL.ok() ? `<p class="small" style="margin-bottom:6px"><b>Thermal printer on this computer</b> (USB, or Bluetooth paired in Windows - it gets a COM port)</p>
        <div class="actions"><button class="btn o sm" id="sp">Choose printer port</button><button class="btn o sm" id="st">Test print</button>
        <label class="small muted">Speed <select id="bd">${[9600, 19200, 38400, 57600, 115200].map(b => `<option ${Number(store.get('sl_baud') || 9600) === b ? 'selected' : ''}>${b}</option>`).join('')}</select></label></div>
        <p class="small muted">Pair a Bluetooth printer first in Windows Settings → Bluetooth & devices. When asked to choose a port, pick the printer's "Outgoing" COM port.</p>` : ''}
    </div>
    <div class="card" style="max-width:640px"><h3>🔵 Bluetooth printer</h3>
      ${BT.ok() ? `<p class="small">Selected: <b>${p ? esc(p.name) : 'none'}</b></p>
        <p class="small muted">First pair the printer in the phone's Bluetooth settings (PIN is usually 0000 or 1234), then tap Choose.</p>
        <div class="actions"><button class="btn" id="bc">Choose printer</button>${p ? '<button class="btn o" id="bt">Test print</button>' : ''}</div><div id="bl" class="mt"></div>`
      : `<p class="small muted">Bluetooth printing works in the <b>ShopLedger Android app</b>. On this device you can still print with the normal print window, share as image/PDF, or send receipts to a phone that is a print station.</p>`}
    </div>
    <div class="card" style="max-width:640px"><h3>📲 Print station</h3>
      <p class="small muted" style="margin-top:0">Turn this on for the phone that has the Bluetooth printer. When someone taps "Print on ${esc(deviceName())}" on the PC or another phone, the receipt pops up here, ready to print or share. Keep ShopLedger open on this phone.</p>
      <label class="chk"><input type="checkbox" id="ps" ${store.get('sl_station') === '1' ? 'checked' : ''}> This device is a print station</label>
      <label class="chk"><input type="checkbox" id="ap" ${store.get('sl_autoprint') === '1' ? 'checked' : ''}> Print automatically on the Bluetooth printer when a receipt arrives</label></div>`;
  $('#nt').onclick = () => runNetTest($('#ntr'));
  $('#dn').onchange = e => store.set('sl_device_name', e.target.value.trim());
  $('#dw').onchange = e => { store.set('sl_width', e.target.value); toast('Saved'); };
  $('#ps').onchange = e => { store.set('sl_station', e.target.checked ? '1' : '0'); if (!e.target.checked) api('/print/station', { method: 'POST', body: { id: deviceId(), off: true } }).catch(() => {}); toast(e.target.checked ? 'Print station on' : 'Print station off'); };
  $('#ap').onchange = e => store.set('sl_autoprint', e.target.checked ? '1' : '0');
  $('#md').onchange = e => { store.set('sl_main', e.target.checked ? '1' : '0'); toast(e.target.checked ? 'This is now the main device' : 'Main device turned off'); };
  $('#pcb') && ($('#pcb').onclick = () => setupPcBackups().catch(fail));
  $('#pm').onchange = e => { store.set('sl_printmode', e.target.value); toast('Saved'); };
  const testT = () => ({ label: 'Test print', number: 'TEST', date: todayStr(), party_name: '', items: [{ name: 'Printer is working ✔', qty: 1, rate: 0, amount: 0 }], subtotal: 0, discount: 0, tax: 0, total: 0, paid: 0, payment_mode: 'Cash', type: 'sale', user_name: S.user.name });
  $('#sp') && ($('#sp').onclick = () => serialPort(true).then(() => toast('Printer port saved')).catch(e => { if (e.name !== 'NotFoundError') fail(e); }));
  $('#st') && ($('#st').onclick = () => serialPrintTxn(testT(), false).catch(fail));
  $('#bd') && ($('#bd').onchange = e => store.set('sl_baud', e.target.value));
  if (!BT.ok()) return;
  $('#bc').onclick = () => {
    const r = BRIDGE.btList();
    if (r === 'PERMISSION') return toast('Allow "Nearby devices" for ShopLedger, then tap Choose again', true);
    if (r === 'OFF') return toast('Turn on Bluetooth first', true);
    let list = []; try { list = JSON.parse(r); } catch { return toast(r, true); }
    $('#bl').innerHTML = list.length ? list.map((d, k) => `<button class="btn o" style="width:100%;margin-bottom:6px;justify-content:flex-start" data-k="${k}">🖨 ${esc(d.name || d.address)} <small class="muted">${esc(d.address)}</small></button>`).join('')
      : '<div class="small neg">No paired devices. Pair the printer in Bluetooth settings first.</div>';
    $$('#bl [data-k]').forEach(b => b.onclick = () => { store.set('sl_bt', JSON.stringify(list[Number(b.dataset.k)])); toast('Printer saved'); route(); });
  };
  $('#bt') && ($('#bt').onclick = () => btPrintTxn(testT()));
}


// ======================= v3.1 additions =======================

// --- requests give up after 15 s on a bad connection (then the offline copy is used) ---
function nativeFetch(url, opts = {}) {
  const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 15000);
  if (opts.signal) opts.signal.addEventListener('abort', () => ctl.abort());
  return fetch(url, { ...opts, signal: ctl.signal }).finally(() => clearTimeout(t));
}
// --- Android: if the WebView can't reach Supabase (some mobile networks break the phone's DNS),
//     the same request is sent by the Android side, which can look the address up over HTTPS.
const NETFB = { until: 0, n: 0, pend: {} };
const canFallback = () => !!(BRIDGE && BRIDGE.httpAsync);
const isSupabaseUrl = u => { try { return /\.supabase\.(co|in)$/i.test(new URL(u).hostname); } catch { return false; } };
window.__slNet = (id, json) => { const p = NETFB.pend[id]; if (!p) return; delete NETFB.pend[id]; let r; try { r = JSON.parse(json); } catch { r = { error: 'bad answer' }; } p(r); };
function bridgeFetch(url, opts = {}) {
  const headers = {};
  if (opts.headers) (opts.headers instanceof Headers ? opts.headers : new Headers(opts.headers)).forEach((v, k) => { headers[k] = v; });
  const id = 'n' + (++NETFB.n) + '_' + Date.now();
  return new Promise((resolve, reject) => {
    const to = setTimeout(() => { delete NETFB.pend[id]; reject(new TypeError('Failed to fetch (backup route timeout)')); }, 35000);
    NETFB.pend[id] = r => {
      clearTimeout(to);
      if (r.error) return reject(new TypeError('Failed to fetch: ' + r.error));
      const st = r.status === 204 || r.status === 205 || r.status === 304;
      resolve(new Response(st ? null : r.body, { status: r.status, headers: r.headers || {} }));
    };
    BRIDGE.httpAsync(id, JSON.stringify({ url: String(url), method: opts.method || 'GET', headers, body: typeof opts.body === 'string' ? opts.body : undefined }));
  });
}
async function fetchWithTimeout(url, opts = {}) {
  url = typeof url === 'string' ? url : (url && url.url) || String(url);
  const fb = canFallback() && isSupabaseUrl(url) && (opts.body == null || typeof opts.body === 'string');
  if (fb && Date.now() < NETFB.until) return bridgeFetch(url, opts);
  try { return await nativeFetch(url, opts); }
  catch (e) {
    if (!fb || (opts.signal && opts.signal.aborted)) throw e;
    const r = await bridgeFetch(url, opts);
    NETFB.until = Date.now() + 10 * 60000;   // keep using the backup route for 10 minutes
    return r;
  }
}

// --- business profile (logo, address...) ---
function resizeImage(file, maxW = 360) {
  return new Promise((res, rej) => {
    const fr = new FileReader();
    fr.onload = () => { const img = new Image(); img.onload = () => {
      const k = Math.min(1, maxW / img.width), c = document.createElement('canvas');
      c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
      const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.drawImage(img, 0, 0, c.width, c.height);
      res(c.toDataURL('image/png'));
    }; img.onerror = () => rej(new Error('This file is not a picture')); img.src = fr.result; };
    fr.onerror = rej; fr.readAsDataURL(file);
  });
}
async function pageProfile(page, q) {
  if (!can('settings')) throw new Error('Only the owner can change the business profile');
  const s = S.settings;
  let logo = s.logo || '';
  page.innerHTML = `<div class="ph"><div style="flex:1"><h1>🏪 Business profile</h1><div class="sub">${q.first ? 'Welcome! Fill this in once. It is printed on every bill and receipt.' : 'Printed on every bill and receipt.'}</div></div></div>
    <form id="pf" class="card" style="max-width:720px">
      <div class="row" style="align-items:center"><div style="flex:0 0 120px;min-width:0"><div id="lg" style="width:110px;height:110px;border-radius:14px;border:2px dashed #c7d3e0;display:flex;align-items:center;justify-content:center;overflow:hidden;background:#f9fbfd">${logo ? `<img src="${logo}" style="max-width:100%;max-height:100%">` : '<span class="muted small">No logo</span>'}</div></div>
        <div><label class="btn o sm">📷 Choose logo<input type="file" id="lf2" accept="image/*" hidden></label> <button type="button" class="btn o sm" id="lr">Remove</button>
        <p class="small muted">A simple black logo prints best on thermal paper.</p></div></div>
      <label class="f">Business name<input name="company_name" required value="${esc(s.company_name || '')}"></label>
      <label class="f">Tagline (optional)<input name="company_tagline" value="${esc(s.company_tagline || '')}" placeholder="e.g. Wholesale dealers of mobile accessories"></label>
      <label class="f">Address<input name="company_address" value="${esc(s.company_address || '')}" placeholder="Shop no., market, city"></label>
      <div class="row"><label class="f">Phone / WhatsApp<input name="company_phone" value="${esc(s.company_phone || '')}"></label><label class="f">Email<input name="company_email" value="${esc(s.company_email || '')}"></label></div>
      <div class="row"><label class="f">NTN / STRN (optional)<input name="company_ntn" value="${esc(s.company_ntn || '')}"></label><label class="f">Currency<input name="currency" value="${esc(s.currency || 'Rs')}"></label></div>
      <label class="f">Message at the bottom of bills<textarea name="invoice_terms">${esc(s.invoice_terms || '')}</textarea></label>
      <div class="actions"><button class="btn a big">Save profile</button>${q.first ? '<a class="btn o big" href="#/">Later</a>' : ''}</div>
    </form>`;
  const show = () => { $('#lg').innerHTML = logo ? `<img src="${logo}" style="max-width:100%;max-height:100%">` : '<span class="muted small">No logo</span>'; };
  $('#lf2').onchange = async e => { try { if (e.target.files[0]) { logo = await resizeImage(e.target.files[0]); show(); } } catch (er) { fail(er); } };
  $('#lr').onclick = () => { logo = ''; show(); };
  $('#pf').onsubmit = async e => {
    e.preventDefault();
    try { S.settings = await api('/settings', { method: 'PUT', body: { ...formData(e.target), logo } }); toast('Business profile saved ✔'); renderShell(); location.hash = q.first ? '#/' : '#/settings'; } catch (er) { fail(er); }
  };
}

// --- thermal printing as a picture (logo, Urdu, exact layout) ---
const printMode = () => store.get('sl_printmode') || 'image';
async function escposPicture(t, width) {
  const size = width === 80 ? 'thermal80' : 'thermal58', dots = width === 80 ? 576 : 384;
  const src = await receiptCanvas(t, size);
  const h = Math.round(src.height * dots / src.width);
  const c = document.createElement('canvas'); c.width = dots; c.height = h;
  const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, dots, h); g.imageSmoothingQuality = 'high'; g.drawImage(src, 0, 0, dots, h);
  const px = g.getImageData(0, 0, dots, h).data, bw = dots / 8, out = [27, 64];
  for (let y0 = 0; y0 < h; y0 += 128) {           // send in bands so small printers keep up
    const rows = Math.min(128, h - y0);
    out.push(29, 118, 48, 0, bw & 255, bw >> 8, rows & 255, rows >> 8);
    for (let y = y0; y < y0 + rows; y++) for (let xb = 0; xb < bw; xb++) {
      let byte = 0;
      for (let bit = 0; bit < 8; bit++) { const i = (y * dots + xb * 8 + bit) * 4; if (px[i] * 0.3 + px[i + 1] * 0.59 + px[i + 2] * 0.11 < 150) byte |= 128 >> bit; }
      out.push(byte);
    }
  }
  out.push(27, 100, 4, 29, 86, 66, 0);
  return bytesToB64(Uint8Array.from(out));
}
async function receiptBytes(t) {
  const w = receiptWidth();
  return printMode() === 'text' ? escposReceipt(t, w) : await escposPicture(t, w);
}
// laptop / PC: print straight to a thermal printer on a COM port (Bluetooth printers paired in Windows get one)
const SERIAL = { ok: () => !!(navigator.serial && !BRIDGE) };
async function serialPort(ask) {
  const ports = await navigator.serial.getPorts();
  const idx = Number(store.get('sl_serial_idx') || 0);
  if (!ask && ports[idx]) return ports[idx];
  const p = await navigator.serial.requestPort();
  const all = await navigator.serial.getPorts(); store.set('sl_serial_idx', String(Math.max(0, all.indexOf(p))));
  return p;
}
async function serialPrintTxn(t, ask) {
  let port;
  try { port = await serialPort(ask); } catch (e) { if (e.name === 'NotFoundError') return; throw e; }
  toast('Printing…');
  const data = b64ToBytes(await receiptBytes(t));
  await port.open({ baudRate: Number(store.get('sl_baud') || 9600) });
  try {
    const w = port.writable.getWriter();
    for (let i = 0; i < data.length; i += 1024) { await w.write(data.subarray(i, i + 1024)); await new Promise(r => setTimeout(r, 40)); }
    w.releaseLock();
    await new Promise(r => setTimeout(r, 300));
  } finally { await port.close().catch(() => {}); }
  toast('Printed ✔');
}

// --- adding devices with a QR code or join code ---
const b64uEnc = str => btoa(unescape(encodeURIComponent(str))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64uDec = s => decodeURIComponent(escape(atob(s.replace(/-/g, '+').replace(/_/g, '/'))));
const makeJoinCode = () => 'SLJ1.' + b64uEnc(JSON.stringify({ u: CFG.url, k: CFG.key, l: CFG.license }));
function parseJoinCode(code) {
  code = String(code || '').trim();
  const m = /SLJ1\.([A-Za-z0-9_-]+)/.exec(code);
  if (!m) throw new Error('This is not a ShopLedger join code');
  const o = JSON.parse(b64uDec(m[1]));
  if (!o.u || !o.k || !o.l) throw new Error('Join code is incomplete');
  return { url: o.u, key: o.k, license: o.l };
}
function qrSvg(text) {
  const q = window.qrcode(0, 'L'); q.addData(text); q.make();
  return q.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
}
function addDeviceModal() {
  const code = makeJoinCode();
  modal('Add a phone or computer', `<p class="small muted" style="margin-top:0">On the new device: install ShopLedger, open it and tap <b>Scan QR code</b> (phone) or <b>Paste join code</b> (computer). Then that person logs in with their own username and password.</p>
    <div style="max-width:300px;margin:0 auto 12px;background:#fff;padding:8px;border-radius:12px;border:1px solid var(--line)">${qrSvg(code)}</div>
    <div class="actions" style="justify-content:center"><button class="btn" data-a="copy">📋 Copy join code</button><button class="btn g" data-a="wa">💬 Send on WhatsApp</button><button class="btn o" data-a="close">Close</button></div>
    <p class="small muted" style="text-align:center">Only share it with your own staff: it connects to your shop's data (they still need a login).</p>`, (el, close) => {
    el.addEventListener('click', async e => {
      const a = e.target.closest('[data-a]'); if (!a) return;
      if (a.dataset.a === 'close') close();
      if (a.dataset.a === 'copy') { try { await navigator.clipboard.writeText(code); toast('Join code copied'); } catch { prompt('Copy this join code:', code); } }
      if (a.dataset.a === 'wa') {
        const msg = `ShopLedger join code for ${S.settings.company_name || 'our shop'}.\nOpen ShopLedger → "Paste join code" and paste this:\n\n${code}`;
        const url = 'https://wa.me/?text=' + encodeURIComponent(msg);
        if (BRIDGE) BRIDGE.openUrl(url); else window.open(url, '_blank');
      }
    });
  });
}
async function scanQR(onCode) {
  await loadScript('jsQR.js');
  let stream;
  try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } }); }
  catch { return toast('Camera not allowed. Use "Paste join code" instead, or allow the camera for ShopLedger.', true); }
  let stop = false;
  const close = modal('Scan the QR code', `<p class="small muted" style="margin-top:0">On the main device open <b>Settings → Add a phone or computer</b> and point this camera at the QR code.</p>
    <video id="qv" playsinline style="width:100%;border-radius:12px;background:#000"></video><div class="actions mt"><button class="btn o" data-c>Cancel</button></div>`, (el, c) => {
    $('[data-c]', el).onclick = () => { stop = true; c(); };
  });
  const v = $('#qv'); v.srcObject = stream; await v.play().catch(() => {});
  const cv = document.createElement('canvas'), g = cv.getContext('2d', { willReadFrequently: true });
  const tick = () => {
    if (stop || !document.body.contains(v)) { stream.getTracks().forEach(t => t.stop()); return; }
    if (v.videoWidth) {
      cv.width = v.videoWidth; cv.height = v.videoHeight; g.drawImage(v, 0, 0);
      const r = window.jsQR(g.getImageData(0, 0, cv.width, cv.height).data, cv.width, cv.height);
      if (r && r.data && r.data.includes('SLJ1.')) { stop = true; stream.getTracks().forEach(t => t.stop()); close(); onCode(r.data); return; }
    }
    requestAnimationFrame(tick);
  };
  tick();
}
async function joinWith(code) {
  try {
    const c = parseJoinCode(code);
    const lic = await checkLicense(c.license, c.url);
    if (!lic.ok) return toast(lic.why, true);
    store.set('sl_cfg', JSON.stringify(c)); store.set('sl_cache', null);
    toast('Connected ✔ Now log in.'); setTimeout(() => location.reload(), 600);
  } catch (e) { toast(e.message, true); }
}

// --- backups: automatic every 12 hours on the main device, and to Google Drive ---
const isMainDevice = () => store.get('sl_main') === '1';
async function backupJSON() { const data = await api('/backup'); return JSON.stringify(data); }
const backupName = () => `ShopLedger-backup-${(S.settings.company_name || 'shop').replace(/[^\w]+/g, '_')}-${todayStr()}-${new Date().getHours()}h.json`;
async function autoBackupTick() {
  if (!S.user || !isAdmin() || !isMainDevice() || !BRIDGE || !online) return;   // on a PC the scheduled task does this
  const last = Number(store.get('sl_last_backup') || 0);
  if (Date.now() - last < 12 * 3600 * 1000) return;
  try { BRIDGE.saveFile(backupName(), await backupJSON()); store.set('sl_last_backup', String(Date.now())); } catch {}
}
setInterval(autoBackupTick, 30 * 60 * 1000);
setTimeout(autoBackupTick, 20000);
async function backupToDrive() {
  const json = await backupJSON(), name = backupName();
  if (BT.share()) { BRIDGE.shareFile(bytesToB64(new TextEncoder().encode(json)), name, 'application/json'); toast('Choose "Drive" to upload the backup'); return; }
  saveFile(name, json, 'application/json');
  window.open('https://drive.google.com/drive/my-drive', '_blank');
  toast('Backup downloaded. Drag it from Downloads into Google Drive.');
}
// PC automatic backups: the ShopLedger installer includes a small "Auto Backup" tool (Start menu).
// The owner copies a backup code from here into that tool and chooses the folder.
async function setupPcBackups() {
  const { key } = await api('/backupkey', { method: 'POST' });
  const code = 'SLB1.' + b64uEnc(JSON.stringify({ u: CFG.url, k: CFG.key, b: key, s: S.settings.company_name || 'Shop' }));
  let copied = false;
  try { await navigator.clipboard.writeText(code); copied = true; } catch {}
  modal('Automatic backups on this PC', `<ol class="small" style="padding-left:18px;line-height:1.8;margin-top:0">
      <li>Your backup code is ${copied ? '<b>copied</b> ✔' : 'below - copy it'}.</li>
      <li>Open Windows <b>Start → ShopLedger → ShopLedger Auto Backup</b>.</li>
      <li>The code is filled in by itself. Click <b>Browse…</b> to choose your folder, then <b>Save & back up now</b>.</li></ol>
    <textarea readonly rows="3" style="width:100%;font-family:monospace;font-size:11px" id="bkc">${esc(code)}</textarea>
    <p class="small muted">Windows then saves a backup every 12 hours, even when ShopLedger is closed. Choose a folder inside Google Drive (My Drive) and each backup also uploads to Drive. Keep this code private: it can download your shop's data. Making a new code stops the old one.</p>
    <div class="actions"><button class="btn" data-cp>📋 Copy code</button><button class="btn o" data-c>Close</button></div>`, (el, c) => {
    $('[data-c]', el).onclick = c;
    $('[data-cp]', el).onclick = async () => { try { await navigator.clipboard.writeText(code); toast('Copied'); } catch { $('#bkc').select(); document.execCommand('copy'); toast('Copied'); } };
  });
}
function resetDataModal() {
  modal('Clear all data', `<div class="card" style="background:#fff7ed;margin:0 0 12px"><p style="margin:0"><b>🔐 This option is locked by the publisher.</b></p>
    <p class="small" style="margin:6px 0 0">To start fresh, please contact ShopLedger support. We'll gladly help you clear your data safely.</p>
    <div style="font-size:18px;font-weight:800;margin-top:8px">📞 ${SUPPORT.phone}</div>
    <div class="actions"><button type="button" class="btn g sm" id="rwa">💬 WhatsApp support</button></div></div>
    <p class="small muted">Clearing deletes <b>all bills, payments, expenses, items and parties</b>. Users, settings and the business profile stay.</p>
    <form><label class="f">Publisher password<input name="pin" type="password" inputmode="numeric" autocomplete="off" required></label>
    <label class="f">Type DELETE to confirm<input name="confirm" autocomplete="off" required></label>
    <div class="actions"><button class="btn red">Clear everything</button><button type="button" class="btn o" data-c>Cancel</button></div></form>`, (el, close) => {
    $('[data-c]', el).onclick = close;
    $('#rwa', el).onclick = () => whatsapp(SUPPORT.wa, `Assalam o Alaikum, I want to start fresh (clear all data) in ShopLedger.\nShop ID: ${projectRef(CFG.url)}${S.settings.company_name ? '\nShop: ' + S.settings.company_name : ''}`);
    $('form', el).onsubmit = async e => { e.preventDefault(); try { const rr = await api('/reset', { method: 'POST', body: formData(e.target) }); removePhotoFiles(rr && rr.attach_paths); close(); store.set('sl_cache', null); await refreshLists(); toast('All data cleared. Fresh start ✔'); location.hash = '#/'; } catch (er) { fail(er); } };
  });
}

// Live sync: entries made on other devices appear here automatically every 15 seconds.
setInterval(async () => {
  if (!S.user || document.hidden || $('.modal-bg')) return;
  const a = document.activeElement;
  const typing = a && ['INPUT', 'TEXTAREA', 'SELECT'].includes(a.tagName);
  const h = (location.hash || '#/').split('?')[0];
  try {
    if (/^#\/(new|edit)\//.test(h)) { if (!typing) refreshLists().catch(() => {}); return; }
    if (typing) return;
    if (h === '#/' || h === '#' || /^#\/(list|parties|party|items)/.test(h)) softRefresh();
    else api('/ping').catch(() => {});
  } catch {}
}, 15000);
boot();
