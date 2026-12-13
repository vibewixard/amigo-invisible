'use strict';
/* ==CORE== (criptografía, sin DOM) */
const enc = new TextEncoder();
const KDF_ITER = 600000;

function b64u(bytes){ let s=''; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
function ub64(s){ s = s.replace(/-/g,'+').replace(/_/g,'/'); while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
function concat(...arrs){ const out = new Uint8Array(arrs.reduce((n,a)=>n+a.length,0)); let o=0;
  for (const a of arrs){ out.set(a,o); o+=a.length; } return out; }

/* Solo para avisar en el paso 2 si las exclusiones hacen imposible el sorteo (el sorteo real lo hace el servidor). */
function feasible(n, excl){
  const ex = new Set(excl.map(([a,b]) => a+'>'+b));
  // Emparejamiento bipartito (Kuhn): ¿existe una asignación que respete todo?
  const owner = new Array(n).fill(-1);
  const tryAssign = (i, seen) => {
    for (let t=0;t<n;t++){
      if (t===i || ex.has(i+'>'+t) || seen[t]) continue;
      seen[t] = true;
      if (owner[t] < 0 || tryAssign(owner[t], seen)){ owner[t] = i; return true; }
    }
    return false;
  };
  for (let i=0;i<n;i++) if (!tryAssign(i, new Array(n).fill(false))) return false;
  return true;
}

/* Clave X25519 derivada de (grupo, persona, palabra secreta): sirve desde cualquier dispositivo. */
function normPass(p){ return p.normalize('NFKC').trim().toLowerCase(); }
async function deriveKeys(gid, idx, pass){
  const base = await crypto.subtle.importKey('raw', enc.encode(normPass(pass)), 'PBKDF2', false, ['deriveBits']);
  const seed = new Uint8Array(await crypto.subtle.deriveBits(
    {name:'PBKDF2', hash:'SHA-256', salt: enc.encode('amigo-invisible|'+gid+'|'+idx), iterations: KDF_ITER}, base, 256));
  const pkcs8 = concat(new Uint8Array([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x6e,0x04,0x22,0x04,0x20]), seed);
  const priv = await crypto.subtle.importKey('pkcs8', pkcs8, {name:'X25519'}, true, ['deriveBits']);
  const jwk = await crypto.subtle.exportKey('jwk', priv);
  return { priv, pub: jwk.x };
}
async function openBox(priv, boxB64, info){
  const box = ub64(boxB64), epkB = box.slice(0,32), iv = box.slice(32,44), ct = box.slice(44);
  const epk = await crypto.subtle.importKey('raw', epkB, {name:'X25519'}, false, []);
  const shared = await crypto.subtle.deriveBits({name:'X25519', public: epk}, priv, 256);
  const hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({name:'HKDF', hash:'SHA-256', salt: epkB, info: enc.encode(info)},
    hk, {name:'AES-GCM', length:256}, false, ['decrypt']);
  const out = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM', iv}, key, ct));
  return (out[0] << 8) | out[1];
}
const boxInfo = (gid, i) => 'amigo-invisible|'+gid+'|'+i;
/* ==/CORE== */

/* ================= UI ================= */
const app = document.getElementById('app');
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const $ = s => app.querySelector(s);
let pollTimer = null;
const poll = (fn, ms=4000) => { clearInterval(pollTimer); pollTimer = setInterval(fn, ms); };

async function api(method, url, body, token){
  const r = await fetch(url, { method, headers: { 'content-type':'application/json', ...(token ? {'x-admin-token': token} : {}) },
    body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(j.error || 'Error '+r.status); e.status = r.status; throw e; }
  return j;
}
const mine = {
  all(){ try { return JSON.parse(localStorage.getItem('ai:mine')) || []; } catch { return []; } },
  add(g){ localStorage.setItem('ai:mine', JSON.stringify([g, ...this.all().filter(x=>x.id!==g.id)])); },
  del(id){ localStorage.setItem('ai:mine', JSON.stringify(this.all().filter(x=>x.id!==id))); },
};
function go(path){ history.pushState(null, '', path); route(); }
document.addEventListener('click', e => {
  const a = e.target.closest('a[data-nav]');
  if (a && !e.metaKey && !e.ctrlKey){ e.preventDefault(); go(a.getAttribute('href')); }
});
app.addEventListener('click', async e => {
  const c = e.target.closest('[data-copy]');
  if (c){
    try { await navigator.clipboard.writeText(c.dataset.copy); }
    catch { // por http en la red local no hay portapapeles moderno
      const ta = document.createElement('textarea'); ta.value = c.dataset.copy; document.body.appendChild(ta);
      ta.select(); document.execCommand('copy'); ta.remove();
    }
    const t=c.textContent; c.textContent='✅ Copiado'; setTimeout(()=>c.textContent=t,1500); }
  const s = e.target.closest('[data-share]');
  if (s) navigator.share({ text: s.dataset.text, url: s.dataset.share }).catch(()=>{});
});

function fmtDate(d){ if (!d) return ''; try { return new Date(d+'T12:00').toLocaleDateString('es-ES',{weekday:'long',day:'numeric',month:'long'}); } catch { return d; } }
function metaHtml(g){
  const p = [];
  if (g.b) p.push('💶 Presupuesto: <b>'+esc(g.b)+'</b>');
  if (g.d) p.push('📅 '+esc(fmtDate(g.d)));
  p.push('👥 '+g.n.length+' personas');
  return '<div class="meta">'+p.map(x=>'<span>'+x+'</span>').join('')+'</div>';
}
function linkBlock(url, text){
  return `<div class="linkbox">${esc(url)}</div>
    <div class="actions">
      <button class="sec" data-copy="${esc(url)}">📋 Copiar</button>
      <a class="btn wa" target="_blank" rel="noopener" href="https://wa.me/?text=${encodeURIComponent(text+'\n'+url)}">WhatsApp</a>
      ${navigator.share ? `<button class="sec" data-share="${esc(url)}" data-text="${esc(text)}">Compartir…</button>` : ''}
    </div>`;
}
function fail(msg){ app.innerHTML = `<div class="card"><h2>Ups</h2><div class="note err">${esc(msg)}</div><a class="btn full" href="/" data-nav>Volver al inicio</a></div>`; }
const note = (el, t, cls='err') => { el.innerHTML = t ? `<div class="note ${cls}">${esc(t)}</div>` : ''; };

/* ---------- Crear grupo: paso 1 (datos) ---------- */
let draft = { t:'', b:'', d:'', names:'', x:[] };

function viewHome(){
  const groups = mine.all();
  app.innerHTML = `
  <div class="card">
    <h2>Cómo funciona</h2>
    <ol class="steps">
      <li>Creas el grupo con todos los participantes. El sorteo se hace en ese momento.</li>
      <li>Mandas el <b>enlace</b> al grupo de WhatsApp.</li>
      <li>Cada uno coge su nombre (una vez cogido, nadie más puede), pone una <b>palabra secreta</b> y ve <b>al instante</b> a quién le regala.</li>
      <li>Tú te unes igual que los demás: no ves el resultado de nadie más.</li>
    </ol>
  </div>
  ${groups.length ? `<div class="card mygroups"><h2>Mis grupos</h2>${groups.map(g=>`<a href="/a/${esc(g.id)}#${esc(g.token)}" data-nav>🎄 ${esc(g.t)}</a>`).join('')}</div>` : ''}
  <div class="card">
    <div class="stepper">Paso 1 de 2</div>
    <h2>Nuevo grupo</h2>
    <label>Nombre del grupo</label>
    <input id="t" placeholder="Navidad familia 2026" maxlength="60" value="${esc(draft.t)}">
    <label>Participantes <span class="hint">(uno por línea, inclúyete a ti)</span></label>
    <textarea id="n" rows="6" placeholder="Ana&#10;Luis&#10;Marta&#10;Pablo">${esc(draft.names)}</textarea>
    <div class="row">
      <div><label>Presupuesto</label><input id="b" placeholder="20 €" maxlength="30" value="${esc(draft.b)}"></div>
      <div><label>Fecha</label><input id="d" type="date" value="${esc(draft.d)}"></div>
    </div>
    <div id="msg"></div>
    <button class="full" id="next">Siguiente →</button>
  </div>`;
  // Quita de «Mis grupos» los que ya no existen en el servidor (borrados o base de datos reiniciada)
  if (groups.length) Promise.all(groups.map(g => api('GET', `/api/groups/${g.id}`).then(() => false, e => e.status === 404)))
    .then(gone => {
      if (!gone.some(Boolean)) return;
      groups.forEach((g, k) => { if (gone[k]) { mine.del(g.id); localStorage.removeItem('ai:me:'+g.id); } });
      const box = app.querySelector('.mygroups');
      if (box && !mine.all().length) box.remove(); else if (box) viewHome();
    });
  $('#next').onclick = () => {
    const names = $('#n').value.split('\n').map(s=>s.trim()).filter(Boolean);
    if (names.length < 3) return note($('#msg'), 'Hacen falta al menos 3 participantes.');
    if (names.some(s=>s.length>40)) return note($('#msg'), 'Algún nombre es demasiado largo (máx. 40).');
    if (new Set(names.map(s=>s.toLowerCase())).size !== names.length)
      return note($('#msg'), 'Hay nombres repetidos. Añade la inicial del apellido para distinguirlos.');
    const namesTxt = names.join('\n');
    if (namesTxt !== draft.names) draft.x = [];
    Object.assign(draft, { t:$('#t').value.trim(), b:$('#b').value.trim(), d:$('#d').value, names:namesTxt });
    viewExclusions();
  };
}

/* ---------- Crear grupo: paso 2 (exclusiones en un sentido) ---------- */
function viewExclusions(){
  const names = draft.names.split('\n');
  let sel = null;
  const render = () => {
    const ok = feasible(names.length, draft.x);
    app.innerHTML = `
    <div class="card">
      <div class="stepper">Paso 2 de 2</div>
      <h2>¿Quién no puede regalar a quién?</h2>
      <p class="sub">Opcional. Toca primero <b>quién regala</b> y luego a quién <b>no puede</b> regalar. Es en un solo sentido: si quieres que tampoco sea al revés, añade también la contraria.</p>
      <div class="chips">${names.map((p,i)=>`<button class="chip ${sel===i?'sel':''}" data-i="${i}">${esc(p)}</button>`).join('')}</div>
      <p class="small">${sel===null ? '① Elige quién regala.' : '② ¿A quién <b>no puede</b> regalar <b>'+esc(names[sel])+'</b>?'}</p>
      ${draft.x.length ? `<ul class="pairs">${draft.x.map(([a,b],k)=>`<li><span>🚫 <b>${esc(names[a])}</b> no puede regalar a <b>${esc(names[b])}</b></span><button data-del="${k}" title="Quitar">✕</button></li>`).join('')}</ul>`
                       : '<p class="small">Sin exclusiones: puede tocarle cualquiera a cualquiera.</p>'}
      <div id="msg">${ok ? '' : '<div class="note err">Con estas exclusiones es imposible hacer el sorteo. Quita alguna.</div>'}</div>
      <div class="note">Al crear el grupo <b>se hace el sorteo</b>. Revisa bien los nombres y las exclusiones.</div>
      <div class="nav2">
        <button class="sec" id="back">← Atrás</button>
        <button id="create" ${ok?'':'disabled'}>Crear y sortear 🎲</button>
      </div>
    </div>`;
    app.querySelectorAll('.chip').forEach(b => b.onclick = () => {
      const i = +b.dataset.i;
      if (sel === null) sel = i;
      else if (sel === i) sel = null;
      else { if (!draft.x.some(([p,q])=>p===sel&&q===i)) draft.x.push([sel,i]); sel = null; }
      render();
    });
    app.querySelectorAll('[data-del]').forEach(b => b.onclick = () => { draft.x.splice(+b.dataset.del,1); render(); });
    $('#back').onclick = viewHome;
    $('#create').onclick = async () => {
      $('#create').disabled = true; $('#create').textContent = 'Creando…';
      try {
        const r = await api('POST', '/api/groups', { t:draft.t, b:draft.b, d:draft.d, n:names, x:draft.x });
        mine.add({ id:r.id, token:r.admin, t:draft.t || 'Amigo invisible' });
        draft = { t:'', b:'', d:'', names:'', x:[] };
        go('/a/'+r.id+'#'+r.admin);
      } catch (e) { note($('#msg'), e.message); $('#create').disabled=false; $('#create').textContent='Crear y sortear 🎲'; }
    };
  };
  render();
}

/* ---------- Panel del organizador ---------- */
async function viewAdmin(id){
  const token = location.hash.slice(1) || (mine.all().find(g=>g.id===id) || {}).token;
  if (!token) return fail('Falta la clave del organizador en el enlace.');
  let g, last = '';
  const load = async () => {
    g = await api('GET', `/api/groups/${id}/admin`, null, token);
    const sig = JSON.stringify(g.taken);
    if (sig !== last){ last = sig; render(); }
  };
  const render = () => {
    const n = g.n.length, joined = g.taken.filter(Boolean).length;
    const invite = CONF.publicUrl + '/g/' + g.id;
    app.innerHTML = `
    <div class="card">
      <h2>🎄 ${esc(g.t)}</h2>${metaHtml(g)}
      <p class="sub">Panel del organizador. Guarda este enlace: es tu llave. El sorteo ya está hecho.</p>
      <label>Enlace para el grupo</label>
      ${linkBlock(invite, '🎁 Amigo invisible «'+g.t+'»: entra, coge tu nombre, pon una palabra secreta y descubre a quién le regalas')}
      <div class="note">Tú también participas: entra en <a href="${esc(invite)}" target="_blank" rel="noopener">el enlace del grupo</a> y coge tu nombre como los demás.</div>
    </div>
    <div class="card">
      <h2>Ya saben a quién regalan (${joined}/${n})</h2>
      <div class="progress"><div style="width:${joined/n*100}%"></div></div>
      <ul class="people">${g.n.map((p,i)=>`<li class="${g.taken[i]?'done':''}"><span>${g.taken[i]?'✅':'⏳'} ${esc(p)}</span></li>`).join('')}</ul>
      ${joined === n
        ? '<div class="note ok">🔐 Ya se han unido todos: la clave del sorteo se ha <b>destruido</b>. Ya no existe ninguna forma de saber quién regala a quién, ni siquiera desde el servidor.</div>'
        : '<p class="small">Se actualiza solo. Cuando se una el último, la clave del sorteo se destruirá.</p>'}
    </div>
    <div class="card">
      <h2>Si algo sale mal</h2>
      <p class="small">Si alguien coge un nombre que no es el suyo, o hay que cambiar algo, puedes repetir el sorteo desde cero.
        Se borra todo y <b>todos</b> tendrán que volver a unirse (con el mismo enlace).</p>
      <div id="msg"></div>
      <div class="nav2"><button class="sec" id="reset">🔁 Repetir sorteo</button><button class="sec" id="del">🗑 Borrar grupo</button></div>
    </div>`;
    $('#reset').onclick = async () => {
      if (!confirm('¿Repetir el sorteo? Los resultados actuales se pierden y todos tendrán que volver a unirse.')) return;
      try { await api('POST', `/api/groups/${id}/reset`, {}, token); last = ''; load(); } catch (e) { note($('#msg'), e.message); }
    };
    $('#del').onclick = async () => {
      if (!confirm('¿Borrar el grupo para todos? No se puede deshacer.')) return;
      await api('DELETE', `/api/groups/${id}/admin`, null, token); mine.del(id); go('/');
    };
  };
  await load();
  mine.add({ id, token, t: g.t });
  poll(() => load().catch(()=>{}));
}

/* ---------- Participante ---------- */
async function viewGroup(id){
  let g = await api('GET', `/api/groups/${id}`);
  const me = localStorage.getItem('ai:me:'+id);
  if ((me !== null && g.taken[+me]) || g.taken.every(Boolean)) return viewLogin(g, me);

  let sel = null;
  const render = (msg='') => {
    app.innerHTML = `
    <div class="card">
      <h2>🎄 ${esc(g.t)}</h2>${metaHtml(g)}
      <p class="sub">Coge tu nombre. Los tachados ya los ha cogido alguien.</p>
      <div class="chips">${g.n.map((p,i)=> g.taken[i]
        ? `<button class="chip taken" disabled title="Ya cogido">🔒 ${esc(p)}</button>`
        : `<button class="chip ${sel===i?'sel':''}" data-i="${i}">${esc(p)}</button>`).join('')}</div>
      ${sel === null ? '' : `
      <label>Palabra secreta <span class="hint">(para volver a verlo más tarde; no se puede recuperar)</span></label>
      <input id="p1" type="password" autocomplete="new-password" placeholder="Algo que recuerdes y nadie adivine">
      <label>Repítela</label>
      <input id="p2" type="password" autocomplete="new-password">
      <label>Lista de deseos <span class="hint">(opcional: la verá quien te regale)</span></label>
      <textarea id="w" rows="3" maxlength="500" placeholder="Talla M, me gustan los libros de misterio…"></textarea>
      <div class="note">⚠️ Asegúrate de que eres <b>${esc(g.n[sel])}</b>: una vez cogido, el nombre queda bloqueado.</div>
      <button class="full" id="go">Soy ${esc(g.n[sel])}: ver a quién le regalo 🎁</button>`}
      <div id="msg"></div>
    </div>
    <div class="card"><p class="small" style="margin:0">¿Ya te uniste antes? <a href="#" id="login">Ver mi resultado otra vez</a></p></div>`;
    if (msg) note($('#msg'), msg);
    $('#login').onclick = e => { e.preventDefault(); viewLogin(g, null); };
    app.querySelectorAll('.chip[data-i]').forEach(b => b.onclick = () => { sel = sel === +b.dataset.i ? null : +b.dataset.i; render(); });
    if (sel === null) return;
    $('#go').onclick = async () => {
      const p1 = $('#p1').value, p2 = $('#p2').value;
      if (normPass(p1).length < 4) return note($('#msg'), 'La palabra secreta debe tener al menos 4 caracteres.');
      if (normPass(p1) !== normPass(p2)) return note($('#msg'), 'Las palabras no coinciden.');
      $('#go').disabled = true; $('#go').textContent = 'Abriendo tu sobre…';
      try {
        const { priv, pub } = await deriveKeys(g.id, sel, p1);
        g = await api('POST', `/api/groups/${id}/join`, { i: sel, k: pub, w: $('#w').value.trim() });
        localStorage.setItem('ai:me:'+id, String(sel));
        const t = await openBox(priv, g.c[sel], boxInfo(g.id, sel));
        showResult(g, sel, t, true);
      } catch (e) {
        g = await api('GET', `/api/groups/${id}`).catch(()=>g);
        sel = null; render(e.message);
      }
    };
  };
  render();
  poll(async () => {               // refresca los nombres cogidos mientras eliges
    if (sel !== null) return;
    const ng = await api('GET', `/api/groups/${id}`).catch(()=>null);
    if (ng && JSON.stringify(ng.taken) !== JSON.stringify(g.taken)){ g = ng; render(); }
  });
}

/* Volver a ver el resultado: nombre + palabra secreta */
function viewLogin(g, me){
  clearInterval(pollTimer);
  const anyFree = g.taken.some(t=>!t);
  app.innerHTML = `
  <div class="card">
    <h2>🎄 ${esc(g.t)}</h2>${metaHtml(g)}
    <p class="sub">Elige tu nombre y pon tu palabra secreta para ver a quién le regalas.</p>
    <label>¿Quién eres?</label>
    <select id="who"><option value="">— Elige tu nombre —</option>${g.n.map((p,i)=> g.taken[i] ? `<option value="${i}" ${String(i)===me?'selected':''}>${esc(p)}</option>` : '').join('')}</select>
    <label>Palabra secreta</label>
    <input id="p" type="password" autocomplete="current-password">
    <div id="msg"></div>
    <button class="full" id="go">🎁 Ver a quién le regalo</button>
  </div>
  ${anyFree ? `<div class="card"><p class="small" style="margin:0">¿Aún no te has unido? <a href="#" id="join">Coger mi nombre</a></p></div>` : ''}`;
  if (anyFree) $('#join').onclick = e => { e.preventDefault(); localStorage.removeItem('ai:me:'+g.id); viewGroup(g.id); };
  const open = async () => {
    const i = $('#who').value, p = $('#p').value;
    if (i === '' || !p) return note($('#msg'), 'Elige tu nombre y escribe tu palabra secreta.');
    $('#go').disabled = true; $('#go').textContent = 'Abriendo…';
    try {
      const fresh = await api('GET', `/api/groups/${g.id}`);
      const { priv } = await deriveKeys(g.id, +i, p);
      const t = await openBox(priv, fresh.c[+i], boxInfo(g.id, +i));
      localStorage.setItem('ai:me:'+g.id, i);
      showResult(fresh, +i, t, false);
    } catch {
      $('#go').disabled = false; $('#go').textContent = '🎁 Ver a quién le regalo';
      note($('#msg'), 'Palabra secreta incorrecta.');
    }
  };
  $('#go').onclick = open;
  $('#p').onkeydown = e => { if (e.key === 'Enter') open(); };
}

/* ---------- Sonidos (Web Audio, sin archivos) ---------- */
let actx = null;
function beep(freq, dur, vol=0.05, type='square', when=0){
  try {
    actx ||= new (window.AudioContext || window.webkitAudioContext)();
    const t0 = actx.currentTime + when, o = actx.createOscillator(), gn = actx.createGain();
    o.type = type; o.frequency.value = freq;
    gn.gain.setValueAtTime(vol, t0); gn.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
    o.connect(gn).connect(actx.destination); o.start(t0); o.stop(t0 + dur);
  } catch {}
}
const tick = () => beep(1100 + Math.random()*200, 0.025, 0.035);
const jingle = () => [523, 659, 784, 1047, 784, 1047].forEach((f,k) => beep(f, k===5 ? 0.5 : 0.16, 0.07, 'triangle', k*0.11));

function confetti(){
  const colors = ['#c0392b','#1e6b47','#d4a017','#ffffff','#e67e22','#27ae60'];
  for (let k=0;k<90;k++){
    const c = document.createElement('div');
    c.className = 'confetti';
    c.style.left = Math.random()*100 + 'vw';
    c.style.background = colors[k % colors.length];
    c.style.setProperty('--x', (Math.random()*200 - 100) + 'px');
    c.style.setProperty('--r', (Math.random()*1080 - 540) + 'deg');
    c.style.setProperty('--d', (2.2 + Math.random()*2) + 's');
    c.style.animationDelay = Math.random()*0.4 + 's';
    if (k % 3 === 0) c.style.borderRadius = '50%';
    document.body.appendChild(c);
    setTimeout(() => c.remove(), 5000);
  }
}

/* ---------- Resultado con rodillo giratorio ---------- */
function showResult(g, i, t, first){
  clearInterval(pollTimer);
  const H = 60, others = g.n.map((_,k)=>k).filter(k=>k!==i);
  // El rodillo es la lista de nombres (cada uno una sola vez, sin repetir) dando vueltas como una rueda.
  const order = others.map(k=>[Math.random(),k]).sort((a,b)=>a[0]-b[0]).map(x=>x[1]);
  const laps = Math.max(2, Math.ceil(30 / order.length));   // vueltas antes de parar
  const seq = [];
  for (let l=0;l<=laps+1;l++) seq.push(...order);
  const winRow = laps * order.length + order.indexOf(t);     // el ganador en la última vuelta
  const dist = (winRow - 1) * H;                             // queda en la fila central

  app.innerHTML = `
  <div class="card reveal">
    <p class="sub">${esc(g.n[i])}, le regalas a…</p>
    <div class="slot">
      <div class="reel-window">
        <div class="reel">${seq.map(k=>`<div class="item">${esc(g.n[k])}</div>`).join('')}</div>
        <div class="payline"></div>
      </div>
    </div>
    <div class="after" id="after">
      ${g.b || g.d ? `<p class="small">${g.b?'Presupuesto: '+esc(g.b):''}${g.b&&g.d?' · ':''}${g.d?esc(fmtDate(g.d)):''}</p>` : ''}
      ${g.w[t] ? `<div class="wish"><b>Su lista de deseos:</b>\n${esc(g.w[t])}</div>`
               : `<p class="small">${g.taken[t] ? 'No ha dejado lista de deseos.' : 'Todavía no se ha unido: cuando lo haga, si deja lista de deseos la verás aquí.'}</p>`}
      <div class="note">🤫 No se lo digas a nadie.${first ? ' Puedes volver a este enlace cuando quieras con tu palabra secreta.' : ''}</div>
      <button class="sec full" id="hide">Ocultar</button>
    </div>
  </div>`;

  const reel = $('.reel'), slot = $('.slot');
  const land = (celebrate = true) => {
    reel.style.transform = `translateY(${-dist}px)`; reel.style.filter = '';
    slot.classList.add('won');
    $('#after').classList.add('show');
    if (celebrate){ reel.children[winRow].classList.add('win'); jingle(); confetti(); }
  };
  $('#hide').onclick = () => viewLogin(g, String(i));

  // La animación solo la primera vez (al unirse). Al volver a consultarlo se muestra directamente.
  if (!first) return land(false);
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return land();

  const DUR = 4800, t0 = performance.now();
  const ease = p => 1 - Math.pow(1 - p, 4);           // arranca rápido y frena poco a poco
  let lastRow = 0, lastPos = 0;
  const frame = now => {
    const p = Math.min(1, (now - t0) / DUR), pos = ease(p) * dist;
    const speed = pos - lastPos; lastPos = pos;
    reel.style.transform = `translateY(${-pos}px)`;
    reel.style.filter = speed > 8 ? `blur(${Math.min(3, speed/12)}px)` : '';
    const row = Math.floor(pos / H);
    if (row !== lastRow){ lastRow = row; tick(); }
    if (p < 1) requestAnimationFrame(frame); else land();
  };
  requestAnimationFrame(frame);
}

/* ---------- Router ---------- */
async function supported(){
  try { await crypto.subtle.generateKey({name:'X25519'}, false, ['deriveBits']); return true; } catch { return false; }
}
let CONF = null;
function viewClosed(){
  app.innerHTML = `<div class="card"><h2>🎄 Amigo invisible</h2>
    <p class="sub" style="margin:0">Para participar necesitas el enlace de tu grupo. Pídeselo a quien lo organiza.</p></div>`;
}
async function route(){
  clearInterval(pollTimer);
  if (!CONF) { try { CONF = await api('GET', '/api/config'); } catch (e) { return fail(e.message); } }
  const [, kind, id] = location.pathname.split('/');
  try {
    if (kind === 'g' && id) {
      // Solo la parte de participantes cifra; el panel del organizador funciona también por http en la red local.
      if (!window.isSecureContext) return fail('Esta página necesita HTTPS (o abrirse en localhost) para poder cifrar.');
      if (!await supported()) return fail('Tu navegador es demasiado antiguo para el cifrado que usa esta página. Actualízalo.');
      await viewGroup(id);
    }
    else if (!CONF.admin) viewClosed();             // en la web pública no se puede preparar nada
    else if (kind === 'a' && id) await viewAdmin(id);
    else viewHome();
  } catch (e) { fail(e.status === 404 ? 'Este grupo no existe (o lo han borrado).' : e.message); }
  window.scrollTo(0,0);
}
addEventListener('popstate', route);
route();

for (let i=0;i<28;i++){ const f=document.createElement('div'); f.className='flake'; f.textContent='❄'; f.setAttribute('aria-hidden','true');
  f.style.left=Math.random()*100+'vw'; f.style.fontSize=(8+Math.random()*12)+'px';
  f.style.animationDuration=(8+Math.random()*12)+'s'; f.style.animationDelay=(-Math.random()*20)+'s'; document.body.appendChild(f); }
