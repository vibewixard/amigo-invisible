// Amigo Invisible — servidor Node sin dependencias. Base de datos: data/db.json
//
// Cómo se protege el resultado:
//  1. Al crear el grupo el servidor hace el sorteo y guarda cada asignación cifrada con una clave
//     propia de ese grupo, que vive aparte (data/keys/<grupo>.key). En db.json no hay nada legible.
//  2. Cuando alguien se une, su asignación se vuelve a cifrar con SU clave pública (que sale de su
//     palabra secreta) y la copia que el servidor podía descifrar se BORRA. A partir de ahí,
//     ni el servidor ni el organizador pueden saber a quién le regala.
//  3. Cuando se ha unido el último, el archivo de la clave del grupo se DESTRUYE: ya no existe nada
//     con lo que descifrar el sorteo, ni siquiera desde copias antiguas de db.json.
//  4. Cada nombre solo se puede coger una vez.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Configuración desde .env (si existe)
const ENV_FILE = path.join(__dirname, '.env');
if (fs.existsSync(ENV_FILE)) process.loadEnvFile(ENV_FILE);

const PORT = +process.env.PORT || 3000;             // público: unirse y ver el resultado
const ADMIN_PORT = +process.env.ADMIN_PORT || 3001;  // solo este ordenador: crear grupos y panel
const PUBLIC_URL = (process.env.PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const DATA = path.resolve(__dirname, process.env.DATA_DIR || 'data');
const DB_FILE = path.join(DATA, 'db.json');
const KEYS = path.join(DATA, 'keys');
const PUBLIC = path.join(__dirname, 'public');

/* ---------- Almacenamiento ---------- */
fs.mkdirSync(KEYS, { recursive: true });

// Una clave por grupo. Solo sirve hasta que se une el último; entonces se destruye.
const keyPath = (gid) => path.join(KEYS, gid + '.key');
function newKey(gid) { const k = crypto.randomBytes(32); fs.writeFileSync(keyPath(gid), k, { mode: 0o600 }); return k; }
function readKey(gid) { return fs.readFileSync(keyPath(gid)); }
function destroyKey(gid) {
  const f = keyPath(gid);
  if (!fs.existsSync(f)) return;
  fs.writeFileSync(f, crypto.randomBytes(32)); // sobrescribe antes de borrar
  fs.unlinkSync(f);
}

let db = { groups: {} };
if (fs.existsSync(DB_FILE)) db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
function save() {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 1));
  fs.renameSync(tmp, DB_FILE); // escritura atómica
}

/* ---------- Criptografía ---------- */
const rid = (n) => crypto.randomBytes(n).toString('base64url');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function aesEnc(key, plain, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad) c.setAAD(Buffer.from(aad));
  return Buffer.concat([iv, c.update(plain), c.final(), c.getAuthTag()]);
}
function aesDec(key, buf, aad) {
  const iv = buf.subarray(0, 12), tag = buf.subarray(buf.length - 16), ct = buf.subarray(12, buf.length - 16);
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  if (aad) d.setAAD(Buffer.from(aad));
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}
const encTarget = (key, gid, i, t) => aesEnc(key, Buffer.from([t >> 8, t & 255]), gid + '|' + i).toString('base64url');
const decTarget = (key, gid, i, s) => { const b = aesDec(key, Buffer.from(s, 'base64url'), gid + '|' + i); return (b[0] << 8) | b[1]; };

// Caja para el participante: X25519 efímero + HKDF-SHA256 + AES-GCM (mismo formato que abre el navegador).
function sealFor(pubB64u, plain, info) {
  const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: pubB64u }, format: 'jwk' });
  const eph = crypto.generateKeyPairSync('x25519');
  const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: pub });
  const epk = Buffer.from(eph.publicKey.export({ format: 'jwk' }).x, 'base64url');
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, epk, Buffer.from(info), 32));
  return Buffer.concat([epk, aesEnc(key, plain)]).toString('base64url');
}
const boxInfo = (gid, i) => 'amigo-invisible|' + gid + '|' + i;

/* Sorteo. Exclusiones en un solo sentido: [a,b] = a no puede regalar a b.
   Intenta un único ciclo (evita A<->B); si no, cualquier asignación válida. m[quien] = a_quien */
function draw(n, excl) {
  const ex = new Set(excl.map(([a, b]) => a + '>' + b));
  const ok = (a, b) => a !== b && !ex.has(a + '>' + b);
  const shuffle = (a) => { for (let i = a.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  const idx = () => [...Array(n).keys()];
  for (let t = 0; t < 20000; t++) {
    const p = shuffle(idx());
    if (p.every((g, k) => ok(g, p[(k + 1) % n]))) { const m = []; p.forEach((g, k) => (m[g] = p[(k + 1) % n])); return m; }
  }
  for (let t = 0; t < 50000; t++) { const p = shuffle(idx()); if (p.every((v, i) => ok(i, v))) return p; }
  return null;
}
function newDraw(g) {
  const m = draw(g.n.length, g.x);
  if (!m) bad('Con esas exclusiones es imposible hacer el sorteo.');
  destroyKey(g.id);
  const key = newKey(g.id);
  g.p = m.map((t, i) => encTarget(key, g.id, i, t)); // pendientes, solo legibles con la clave del grupo
  g.c = g.n.map(() => null);                    // cajas de cada participante
  g.joins = g.n.map(() => null);
}

/* ---------- API ---------- */
class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const bad = (msg) => { throw new HttpError(400, msg); };
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

function getGroup(id) {
  const g = db.groups[id];
  if (!g) throw new HttpError(404, 'Este grupo no existe.');
  return g;
}
function checkAdmin(g, req) {
  const a = Buffer.from(sha(String(req.headers['x-admin-token'] || ''))), b = Buffer.from(g.adminHash);
  if (!crypto.timingSafeEqual(a, b)) throw new HttpError(403, 'Enlace de organizador no válido.');
}
const view = (g) => ({
  id: g.id, t: g.t, b: g.b, d: g.d, n: g.n,
  taken: g.joins.map(Boolean),
  c: g.c,                                   // cajas cifradas (solo las abre su dueño)
  w: g.joins.map((j) => (j ? j.w : '')),    // listas de deseos
});

const notFound = () => { throw new HttpError(404, 'No encontrado.'); };

async function api(method, parts, body, req, isAdmin) {
  // Crear grupo (y sortear) → solo desde el puerto local
  if (method === 'POST' && parts.length === 1) {
    if (!isAdmin) notFound();
    if (!Array.isArray(body.n)) bad('Faltan los participantes.');
    const n = body.n.map((s) => str(s, 40)).filter(Boolean);
    if (n.length < 3 || n.length > 100) bad('Tiene que haber entre 3 y 100 participantes.');
    if (new Set(n.map((s) => s.toLowerCase())).size !== n.length) bad('Hay nombres repetidos.');
    const x = Array.isArray(body.x) ? body.x : [];
    for (const p of x)
      if (!Array.isArray(p) || p.length !== 2 || !p.every((i) => Number.isInteger(i) && i >= 0 && i < n.length) || p[0] === p[1])
        bad('Exclusión no válida.');
    const id = rid(32), admin = rid(32); // 43 caracteres aleatorios: imposibles de adivinar
    const g = {
      id, adminHash: sha(admin), n, x, createdAt: Date.now(),
      t: str(body.t, 60) || 'Amigo invisible',
      b: str(body.b, 30),
      d: /^\d{4}-\d{2}-\d{2}$/.test(body.d || '') ? body.d : '',
    };
    newDraw(g);
    db.groups[id] = g;
    save();
    return { id, admin };
  }

  if (parts.length < 2) notFound();
  const g = getGroup(parts[1]);
  const action = parts[2] || '';

  if (method === 'GET' && action === '') return view(g);

  // Unirse: coger el nombre (una sola vez) y recibir al momento la caja con el resultado
  if (method === 'POST' && action === 'join') {
    const i = body.i;
    if (!Number.isInteger(i) || i < 0 || i >= g.n.length) bad('Nombre no válido.');
    if (typeof body.k !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(body.k)) bad('Clave no válida.');
    if (g.joins[i]) throw new HttpError(409, 'Ese nombre ya lo ha cogido alguien.');
    const t = decTarget(readKey(g.id), g.id, i, g.p[i]);
    let box;
    try { box = sealFor(body.k, Buffer.from([t >> 8, t & 255]), boxInfo(g.id, i)); }
    catch { bad('Clave no válida.'); }
    g.joins[i] = { w: str(body.w, 500), at: Date.now() };
    g.c[i] = box;
    g.p[i] = null; // se borra la copia que el servidor podía leer
    save();
    if (g.joins.every(Boolean)) destroyKey(g.id); // todos dentro → la clave ya no sirve y se destruye
    return view(g);
  }

  // ---- Organizador: solo desde el puerto local ----
  if (!isAdmin) notFound();
  checkAdmin(g, req);

  if (method === 'GET' && action === 'admin') return view(g);

  // Repetir el sorteo desde cero (todos tendrán que volver a unirse)
  if (method === 'POST' && action === 'reset') {
    newDraw(g);
    save();
    return view(g);
  }

  if (method === 'DELETE' && action === 'admin') {
    delete db.groups[g.id];
    save();
    destroyKey(g.id);
    return { ok: true };
  }

  throw new HttpError(404, 'No encontrado.');
}

/* ---------- Servidor HTTP ---------- */
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
const SECURITY = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
};
function send(res, code, data, type = 'application/json; charset=utf-8') {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', ...SECURITY });
  res.end(type.startsWith('application/json') ? JSON.stringify(data) : data);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 64 * 1024) { reject(new HttpError(413, 'Demasiado grande.')); req.destroy(); } else chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) || {}); } catch { reject(new HttpError(400, 'JSON no válido.')); }
    });
    req.on('error', reject);
  });
}

// Petición de este mismo ordenador y sin pasar por un proxy/túnel (que añaden estas cabeceras)
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const PROXY_HEADERS = ['x-forwarded-for', 'x-real-ip', 'forwarded', 'cf-connecting-ip', 'true-client-ip', 'x-forwarded-host'];
const isLocalRequest = (req) =>
  LOOPBACK.has(req.socket.remoteAddress) &&
  !PROXY_HEADERS.some((h) => h in req.headers) &&
  /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(req.headers.host || '');

function handler(isAdmin) {
  return async (req, res) => {
    const url = new URL(req.url, 'http://x');
    try {
      if (isAdmin && !isLocalRequest(req)) throw new HttpError(403, 'El panel solo se puede usar desde este ordenador.');
      if (url.pathname === '/api/config') return send(res, 200, { admin: isAdmin, publicUrl: PUBLIC_URL });
      if (url.pathname.startsWith('/api/groups')) {
        const parts = url.pathname.split('/').filter(Boolean).slice(1);
        const body = req.method === 'POST' ? await readBody(req) : {};
        return send(res, 200, await api(req.method, parts, body, req, isAdmin));
      }
      if (req.method !== 'GET') return send(res, 405, { error: 'Método no permitido.' });
      const file = ['/app.js', '/style.css'].includes(url.pathname) ? url.pathname : '/index.html';
      send(res, 200, fs.readFileSync(path.join(PUBLIC, file)), TYPES[path.extname(file)]);
    } catch (e) {
      if (!(e instanceof HttpError)) console.error(e);
      send(res, e.code || 500, { error: e instanceof HttpError ? e.message : 'Error del servidor.' });
    }
  };
}

http.createServer(handler(false)).listen(PORT, () =>
  console.log(`🎁 Público (unirse y ver resultado): http://localhost:${PORT}  → enlaces con ${PUBLIC_URL}`));
http.createServer(handler(true)).listen(ADMIN_PORT, '127.0.0.1', () =>
  console.log(`🔒 Organizador (solo este ordenador): http://localhost:${ADMIN_PORT}`));
