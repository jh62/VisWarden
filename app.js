(() => {
  'use strict';

  const STORAGE_KEY = 'vaultlocal.v1';
  const KDF_ITER = 600000;
  const MIN_ITER = 100000;
  const MAX_ITER = 5000000;
  const MIN_PASS_LEN = 10;
  const AUTO_LOCK_MS = 5 * 60 * 1000;
  const CLIPBOARD_CLEAR_MS = 20000;

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const $ = (s) => document.querySelector(s);

  const state = {
    key: null,
    salt: null,
    iter: KDF_ITER,
    entries: [],
    selectedId: null,
    editingId: null,
    query: '',
    lockTimer: null,
    clipTimer: null,
    pendingEnvelope: null,
    pendingFileName: '',
    lockMode: 'create'
  };

  /* ---------- Utilidades ---------- */

  function el(tag, props = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    for (const c of kids.flat()) if (c != null) n.append(c);
    return n;
  }

  const nextFrame = () => new Promise((r) => setTimeout(r, 30));

  let toastTimer;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
  }

  function randInt(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const a = new Uint32Array(1);
    do { crypto.getRandomValues(a); } while (a[0] >= limit);
    return a[0] % max;
  }

  function uid() {
    const b = crypto.getRandomValues(new Uint8Array(16));
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  }

  function fmtDate(ts) {
    return ts ? new Date(ts).toLocaleString('es-AR') : '-';
  }

  /* ---------- Criptografía ---------- */

  function b64e(buf) {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    }
    return btoa(s);
  }

  function b64d(str) {
    return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
  }

  async function deriveKey(pass, salt, iter) {
    const base = await crypto.subtle.importKey(
      'raw', enc.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptVault(key, entries, salt, iter) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = enc.encode(JSON.stringify({ entries }));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);
    return {
      app: 'vaultlocal',
      version: 1,
      kdf: 'PBKDF2-SHA256',
      iterations: iter,
      cipher: 'AES-256-GCM',
      salt: b64e(salt),
      iv: b64e(iv),
      data: b64e(ct)
    };
  }

  function validateEnvelope(env) {
    if (!env || env.app !== 'vaultlocal' || env.version !== 1) throw new Error('El archivo no es un backup válido.');
    if (env.kdf !== 'PBKDF2-SHA256' || env.cipher !== 'AES-256-GCM') throw new Error('Formato de cifrado no soportado.');
    const it = Number(env.iterations);
    if (!Number.isInteger(it) || it < MIN_ITER || it > MAX_ITER) throw new Error('Parámetros de derivación inválidos.');
    if (typeof env.salt !== 'string' || typeof env.iv !== 'string' || typeof env.data !== 'string') throw new Error('Backup incompleto.');
  }

  async function decryptEnvelope(env, pass) {
    validateEnvelope(env);
    const salt = b64d(env.salt);
    const iter = Number(env.iterations);
    const key = await deriveKey(pass, salt, iter);
    let plain;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(env.iv) }, key, b64d(env.data));
    } catch {
      throw new Error('Frase incorrecta o datos dañados.');
    }
    const parsed = JSON.parse(dec.decode(plain));
    const entries = Array.isArray(parsed.entries) ? parsed.entries.map(normalizeEntry) : [];
    return { key, salt, iter, entries };
  }

  async function persist() {
    const env = await encryptVault(state.key, state.entries, state.salt, state.iter);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(env));
  }

  function normalizeEntry(e) {
    const now = Date.now();
    const s = (v, max) => String(v ?? '').slice(0, max);
    return {
      id: s(e.id, 64) || uid(),
      name: s(e.name, 120) || '(sin nombre)',
      username: s(e.username, 200),
      password: s(e.password, 1000),
      url: s(e.url, 500),
      notes: s(e.notes, 5000),
      createdAt: Number(e.createdAt) || now,
      updatedAt: Number(e.updatedAt) || now
    };
  }

  /* ---------- Fuerza y generador ---------- */

  function strengthOf(p) {
    if (!p) return { bits: 0, pct: 0, label: '', color: 'var(--danger)' };
    let pool = 0;
    if (/[a-z]/.test(p)) pool += 26;
    if (/[A-Z]/.test(p)) pool += 26;
    if (/\d/.test(p)) pool += 10;
    if (/[^A-Za-z0-9]/.test(p)) pool += 33;
    const bits = p.length * Math.log2(pool || 1);
    if (bits < 40) return { bits, pct: 25, label: 'Débil', color: 'var(--danger)' };
    if (bits < 60) return { bits, pct: 50, label: 'Media', color: 'var(--warn)' };
    if (bits < 80) return { bits, pct: 75, label: 'Buena', color: 'var(--ok)' };
    return { bits, pct: 100, label: 'Muy fuerte', color: 'var(--ok)' };
  }

  function paintStrength(box, pass) {
    const s = strengthOf(pass);
    const bar = box.querySelector('.strength-bar span');
    bar.style.width = s.pct + '%';
    bar.style.background = s.color;
    box.querySelector('small').textContent = pass ? `${s.label} (~${Math.round(s.bits)} bits)` : '';
  }

  function generatePassword(len, o) {
    const sets = [];
    if (o.lower) sets.push('abcdefghijkmnopqrstuvwxyz');
    if (o.upper) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
    if (o.digits) sets.push('23456789');
    if (o.symbols) sets.push('!@#$%^&*()-_=+[]{};:,.?');
    if (!sets.length) return '';
    const pool = sets.join('');
    const out = sets.map((s) => s[randInt(s.length)]);
    while (out.length < len) out.push(pool[randInt(pool.length)]);
    for (let i = out.length - 1; i > 0; i--) {
      const j = randInt(i + 1);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out.slice(0, len).join('');
  }

  /* ---------- Portapapeles ---------- */

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = el('textarea', { style: 'position:fixed;opacity:0' });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(`${label} copiado (se borra en ${CLIPBOARD_CLEAR_MS / 1000} s)`);
    clearTimeout(state.clipTimer);
    state.clipTimer = setTimeout(() => {
      if (navigator.clipboard) navigator.clipboard.writeText('').catch(() => {});
    }, CLIPBOARD_CLEAR_MS);
  }

  /* ---------- Bloqueo / Desbloqueo ---------- */

  function showLockScreen() {
    $('#app').hidden = true;
    $('#lock-screen').hidden = false;
    const has = !!localStorage.getItem(STORAGE_KEY);
    state.lockMode = has ? 'unlock' : 'create';
    $('#lock-pass').value = '';
    $('#lock-confirm').value = '';
    $('#lock-error').hidden = true;
    $('#lock-confirm-wrap').hidden = has;
    $('#lock-strength').hidden = has;
    $('#lock-warning').hidden = has;
    $('#lock-submit').textContent = has ? 'Desbloquear' : 'Crear vault';
    $('#lock-desc').textContent = has
      ? 'Ingresá tu frase secreta para desbloquear.'
      : 'Primera vez: elegí una frase secreta larga. Con ella se cifra todo.';
    paintStrength($('#lock-strength'), '');
    $('#lock-pass').focus();
  }

  function lockVault() {
    clearTimeout(state.lockTimer);
    state.key = null;
    state.salt = null;
    state.entries = [];
    state.selectedId = null;
    state.query = '';
    $('#search').value = '';
    $('#list').replaceChildren();
    $('#detail').replaceChildren();
    $('#menu').open = false;
    for (const d of document.querySelectorAll('dialog[open]')) d.close();
    showLockScreen();
  }

  function enterApp() {
    $('#lock-screen').hidden = true;
    $('#app').hidden = false;
    $('#lock-pass').value = '';
    $('#lock-confirm').value = '';
    state.selectedId = null;
    render();
    resetAutoLock();
    $('#search').focus();
  }

  function resetAutoLock() {
    if (!state.key) return;
    clearTimeout(state.lockTimer);
    state.lockTimer = setTimeout(() => {
      lockVault();
      toast('Vault bloqueado por inactividad');
    }, AUTO_LOCK_MS);
  }

  async function onLockSubmit(ev) {
    ev.preventDefault();
    const err = $('#lock-error');
    const btn = $('#lock-submit');
    err.hidden = true;
    const pass = $('#lock-pass').value;

    try {
      if (state.lockMode === 'create') {
        if (pass.length < MIN_PASS_LEN) throw new Error(`La frase debe tener al menos ${MIN_PASS_LEN} caracteres.`);
        if (pass !== $('#lock-confirm').value) throw new Error('Las frases no coinciden.');
        btn.disabled = true; btn.textContent = 'Procesando…';
        await nextFrame();
        state.salt = crypto.getRandomValues(new Uint8Array(16));
        state.iter = KDF_ITER;
        state.key = await deriveKey(pass, state.salt, state.iter);
        state.entries = [];
        await persist();
      } else {
        btn.disabled = true; btn.textContent = 'Desbloqueando…';
        await nextFrame();
        const env = JSON.parse(localStorage.getItem(STORAGE_KEY));
        const r = await decryptEnvelope(env, pass);
        Object.assign(state, { key: r.key, salt: r.salt, iter: r.iter, entries: r.entries });
      }
      enterApp();
    } catch (e) {
      err.textContent = e.message || 'Error inesperado.';
      err.hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = state.lockMode === 'create' ? 'Crear vault' : 'Desbloquear';
    }
  }

  /* ---------- Render ---------- */

  function filtered() {
    const q = state.query.trim().toLowerCase();
    const terms = q ? q.split(/\s+/) : [];
    return state.entries
      .filter((e) => {
        const hay = `${e.name} ${e.username} ${e.url} ${e.notes}`.toLowerCase();
        return terms.every((t) => hay.includes(t));
      })
      .sort((a, b) => a.name.localeCompare(b.name, 'es', { sensitivity: 'base' }));
  }

  function render() {
    const items = filtered();
    $('#count').textContent = `${items.length} de ${state.entries.length} entradas`;
    const list = $('#list');
    list.replaceChildren();

    if (!items.length) {
      list.append(el('li', { class: 'empty', text: state.entries.length ? 'Sin resultados.' : 'Todavía no hay entradas. Creá la primera con “+ Nuevo”.' }));
    }
    for (const e of items) {
      list.append(el('li', {},
        el('button', {
          type: 'button',
          class: e.id === state.selectedId ? 'active' : '',
          onclick: () => { state.selectedId = e.id; render(); }
        },
          el('span', { class: 'avatar', text: (e.name[0] || '?').toUpperCase() }),
          el('span', { class: 'item-text' },
            el('div', { class: 'item-name', text: e.name }),
            el('div', { class: 'item-sub', text: e.username || e.url || '' })
          )
        )
      ));
    }
    renderDetail();
  }

  function fieldRow(label, value, opts = {}) {
    let shown = !opts.secret;
    const valueEl = el('div', { class: 'field-value' + (opts.mono ? ' mono' : '') });
    const paint = () => { valueEl.textContent = shown ? value : '•'.repeat(Math.min(value.length, 16)); };
    paint();

    const actions = el('div', { class: 'field-actions' });
    if (opts.secret) {
      const t = el('button', { type: 'button', class: 'btn small', text: 'Mostrar' });
      t.addEventListener('click', () => { shown = !shown; t.textContent = shown ? 'Ocultar' : 'Mostrar'; paint(); });
      actions.append(t);
    }
    if (opts.link && /^https?:\/\//i.test(value)) {
      valueEl.replaceChildren(el('a', { href: value, target: '_blank', rel: 'noopener noreferrer', text: value }));
    }
    actions.append(el('button', { type: 'button', class: 'btn small', text: 'Copiar', onclick: () => copyText(value, label) }));

    return el('div', { class: 'field' },
      el('div', { class: 'field-body' }, el('div', { class: 'field-label', text: label }), valueEl),
      actions
    );
  }

  function renderDetail() {
    const box = $('#detail');
    box.replaceChildren();
    const e = state.entries.find((x) => x.id === state.selectedId);
    if (!e) {
      box.append(el('div', { class: 'empty', text: 'Seleccioná una entrada para ver sus datos.' }));
      return;
    }
    const wrap = el('div', { class: 'detail' },
      el('div', { class: 'detail-head' },
        el('span', { class: 'avatar', text: (e.name[0] || '?').toUpperCase() }),
        el('h2', { text: e.name })
      )
    );
    if (e.username) wrap.append(fieldRow('Usuario', e.username));
    if (e.password) wrap.append(fieldRow('Contraseña', e.password, { secret: true, mono: true }));
    if (e.url) wrap.append(fieldRow('URL', e.url, { link: true }));
    if (e.notes) wrap.append(fieldRow('Notas', e.notes));
    wrap.append(
      el('div', { class: 'meta', text: `Creada: ${fmtDate(e.createdAt)} · Modificada: ${fmtDate(e.updatedAt)}` }),
      el('div', { class: 'detail-actions' },
        el('button', { type: 'button', class: 'btn primary', text: 'Editar', onclick: () => openEntryDialog(e) }),
        el('button', { type: 'button', class: 'btn danger', text: 'Eliminar', onclick: () => deleteEntry(e) })
      )
    );
    box.append(wrap);
  }

  /* ---------- Entradas ---------- */

  function openEntryDialog(entry) {
    state.editingId = entry ? entry.id : null;
    $('#entry-title').textContent = entry ? 'Editar entrada' : 'Nueva entrada';
    $('#f-name').value = entry?.name || '';
    $('#f-username').value = entry?.username || '';
    $('#f-password').value = entry?.password || '';
    $('#f-password').type = 'password';
    $('#f-toggle').textContent = 'Mostrar';
    $('#f-url').value = entry?.url || '';
    $('#f-notes').value = entry?.notes || '';
    $('#gen-panel').hidden = true;
    $('#entry-error').hidden = true;
    paintStrength($('#f-strength'), $('#f-password').value);
    $('#entry-dialog').showModal();
    $('#f-name').focus();
  }

  async function onEntrySubmit(ev) {
    ev.preventDefault();
    const name = $('#f-name').value.trim();
    if (!name) return;
    const now = Date.now();
    const data = {
      name,
      username: $('#f-username').value.trim(),
      password: $('#f-password').value,
      url: $('#f-url').value.trim(),
      notes: $('#f-notes').value
    };
    try {
      let id = state.editingId;
      if (id) {
        const e = state.entries.find((x) => x.id === id);
        Object.assign(e, data, { updatedAt: now });
      } else {
        id = uid();
        state.entries.push({ id, ...data, createdAt: now, updatedAt: now });
      }
      await persist();
      state.selectedId = id;
      $('#entry-dialog').close();
      render();
      toast('Guardado');
    } catch (e) {
      $('#entry-error').textContent = 'No se pudo guardar: ' + e.message;
      $('#entry-error').hidden = false;
    }
  }

  async function deleteEntry(e) {
    if (!confirm(`¿Eliminar "${e.name}"? No se puede deshacer.`)) return;
    state.entries = state.entries.filter((x) => x.id !== e.id);
    state.selectedId = null;
    await persist();
    render();
    toast('Entrada eliminada');
  }

  /* ---------- Exportar / Importar ---------- */

  async function exportBackup() {
    $('#menu').open = false;
    await persist();
    const blob = new Blob([localStorage.getItem(STORAGE_KEY)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = el('a', { href: url, download: `vault-backup-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast('Backup cifrado exportado');
  }

  function pickImportFile() {
    $('#menu').open = false;
    const input = $('#file-input');
    input.value = '';
    input.click();
  }

  async function onFileChosen() {
    const file = $('#file-input').files[0];
    if (!file) return;
    try {
      if (file.size > 50 * 1024 * 1024) throw new Error('Archivo demasiado grande.');
      const env = JSON.parse(await file.text());
      validateEnvelope(env);
      state.pendingEnvelope = env;
      state.pendingFileName = file.name;
    } catch (e) {
      toast(e instanceof SyntaxError ? 'El archivo no es un JSON válido.' : e.message);
      return;
    }
    const unlocked = !!state.key;
    $('#import-file').textContent = `Archivo: ${state.pendingFileName}`;
    $('#import-pass').value = '';
    $('#import-error').hidden = true;
    $('#import-mode').hidden = !unlocked;
    $('#import-warning').hidden = unlocked || !localStorage.getItem(STORAGE_KEY);
    $('#import-dialog').showModal();
    $('#import-pass').focus();
  }

  async function onImportSubmit(ev) {
    ev.preventDefault();
    const btn = $('#import-submit');
    const err = $('#import-error');
    err.hidden = true;
    btn.disabled = true; btn.textContent = 'Descifrando…';
    await nextFrame();
    try {
      const r = await decryptEnvelope(state.pendingEnvelope, $('#import-pass').value);
      const unlocked = !!state.key;
      const mode = document.querySelector('input[name="imode"]:checked').value;

      if (unlocked && mode === 'merge') {
        const map = new Map(state.entries.map((e) => [e.id, e]));
        let added = 0, updated = 0;
        for (const e of r.entries) {
          const cur = map.get(e.id);
          if (!cur) { map.set(e.id, e); added++; }
          else if (e.updatedAt > cur.updatedAt) { map.set(e.id, e); updated++; }
        }
        state.entries = [...map.values()];
        await persist();
        toast(`Importado: ${added} nuevas, ${updated} actualizadas`);
        render();
      } else {
        Object.assign(state, { key: r.key, salt: r.salt, iter: r.iter, entries: r.entries });
        await persist();
        toast(`Vault restaurado: ${r.entries.length} entradas`);
        enterApp();
      }
      state.pendingEnvelope = null;
      $('#import-dialog').close();
    } catch (e) {
      err.textContent = e.message;
      err.hidden = false;
    } finally {
      btn.disabled = false; btn.textContent = 'Importar';
    }
  }

  /* ---------- Cambiar frase / borrar ---------- */

  async function onPassChange(ev) {
    ev.preventDefault();
    const err = $('#pc-error');
    const btn = $('#pc-submit');
    err.hidden = true;
    const oldP = $('#pc-old').value, newP = $('#pc-new').value, newP2 = $('#pc-new2').value;
    try {
      if (newP.length < MIN_PASS_LEN) throw new Error(`La frase nueva debe tener al menos ${MIN_PASS_LEN} caracteres.`);
      if (newP !== newP2) throw new Error('Las frases nuevas no coinciden.');
      btn.disabled = true; btn.textContent = 'Procesando…';
      await nextFrame();
      await decryptEnvelope(JSON.parse(localStorage.getItem(STORAGE_KEY)), oldP).catch(() => {
        throw new Error('La frase actual es incorrecta.');
      });
      state.salt = crypto.getRandomValues(new Uint8Array(16));
      state.iter = KDF_ITER;
      state.key = await deriveKey(newP, state.salt, state.iter);
      await persist();
      $('#pass-dialog').close();
      toast('Frase cambiada. Exportá un backup nuevo.');
    } catch (e) {
      err.textContent = e.message;
      err.hidden = false;
    } finally {
      btn.disabled = false; btn.textContent = 'Cambiar';
    }
  }

  function wipeVault() {
    $('#menu').open = false;
    if (!confirm('Esto borra TODO el vault guardado en este navegador. Si no exportaste un backup, se pierde. ¿Continuar?')) return;
    localStorage.removeItem(STORAGE_KEY);
    lockVault();
    toast('Vault borrado');
  }

  /* ---------- Eventos ---------- */

  function init() {
    if (!window.crypto || !crypto.subtle) {
      document.body.replaceChildren(el('p', { class: 'error', style: 'padding:24px', text: 'Este navegador no soporta Web Crypto (o la página no está en un contexto seguro).' }));
      return;
    }

    $('#lock-form').addEventListener('submit', onLockSubmit);
    $('#lock-pass').addEventListener('input', (e) => { if (state.lockMode === 'create') paintStrength($('#lock-strength'), e.target.value); });
    $('#lock-import').addEventListener('click', pickImportFile);

    $('#search').addEventListener('input', (e) => { state.query = e.target.value; render(); });
    $('#btn-new').addEventListener('click', () => openEntryDialog(null));
    $('#btn-lock').addEventListener('click', lockVault);
    $('#btn-export').addEventListener('click', exportBackup);
    $('#btn-import').addEventListener('click', pickImportFile);
    $('#btn-change-pass').addEventListener('click', () => {
      $('#menu').open = false;
      $('#pass-form').reset();
      $('#pc-error').hidden = true;
      $('#pass-dialog').showModal();
    });
    $('#btn-wipe').addEventListener('click', wipeVault);

    $('#file-input').addEventListener('change', onFileChosen);
    $('#import-form').addEventListener('submit', onImportSubmit);
    $('#pass-form').addEventListener('submit', onPassChange);
    $('#entry-form').addEventListener('submit', onEntrySubmit);

    $('#f-password').addEventListener('input', (e) => paintStrength($('#f-strength'), e.target.value));
    $('#f-toggle').addEventListener('click', () => {
      const i = $('#f-password');
      const show = i.type === 'password';
      i.type = show ? 'text' : 'password';
      $('#f-toggle').textContent = show ? 'Ocultar' : 'Mostrar';
    });
    $('#f-gen-toggle').addEventListener('click', () => { $('#gen-panel').hidden = !$('#gen-panel').hidden; });
    $('#gen-len').addEventListener('input', (e) => { $('#gen-len-val').textContent = e.target.value; });
    $('#gen-run').addEventListener('click', () => {
      const pw = generatePassword(Number($('#gen-len').value), {
        lower: $('#gen-lower').checked, upper: $('#gen-upper').checked,
        digits: $('#gen-digits').checked, symbols: $('#gen-symbols').checked
      });
      if (!pw) { toast('Elegí al menos un tipo de caracter'); return; }
      $('#f-password').value = pw;
      $('#f-password').type = 'text';
      $('#f-toggle').textContent = 'Ocultar';
      paintStrength($('#f-strength'), pw);
    });

    document.addEventListener('click', (e) => {
      const c = e.target.closest('[data-close]');
      if (c) c.closest('dialog').close();
      const menu = $('#menu');
      if (menu.open && !menu.contains(e.target)) menu.open = false;
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && state.key && !/^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName) && !document.querySelector('dialog[open]')) {
        e.preventDefault();
        $('#search').focus();
      }
    });

    for (const ev of ['mousemove', 'keydown', 'click', 'touchstart', 'scroll']) {
      document.addEventListener(ev, () => resetAutoLock(), { passive: true });
    }

    showLockScreen();
  }

  init();
})();
