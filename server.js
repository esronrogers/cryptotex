// Cryptotex — servidor do simulador de trader (saldo fictício, sem dinheiro real)
// Serve o app (pasta public), contas de jogador (login/cadastro), salva o progresso e o Ranking da Galera.
// Armazenamento: Firebase se configurado (igual ao RV Express); senão, arquivo local
// (no plano grátis do Render o arquivo some quando o servidor reinicia).

const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET || 'cryptotex-troque-este-segredo';

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '80kb' }));
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));

/* ---------- armazenamento ---------- */
let store;
(function initStore() {
  const url = process.env.FIREBASE_DATABASE_URL;
  const credPath = process.env.FIREBASE_CREDENTIALS || '/etc/secrets/firebase-service-account.json';
  if (url && fs.existsSync(credPath)) {
    try {
      const admin = require('firebase-admin');
      admin.initializeApp({ credential: admin.credential.cert(JSON.parse(fs.readFileSync(credPath, 'utf8'))), databaseURL: url });
      const db = admin.database();
      const ref = (col, id) => db.ref('cryptotex/' + col + (id ? '/' + id : ''));
      store = {
        kind: 'firebase',
        get: async (col, id) => (await ref(col, id).once('value')).val(),
        set: async (col, id, v) => ref(col, id).set(v),
        all: async (col) => (await ref(col).once('value')).val() || {},
      };
      console.log('Armazenamento: Firebase');
      return;
    } catch (e) { console.error('Firebase falhou, usando arquivo:', e.message); }
  }
  const file = path.join(__dirname, 'data', 'cryptotex.json');
  let mem = { users: {}, emails: {}, ranking: {} };
  try { mem = Object.assign(mem, JSON.parse(fs.readFileSync(file, 'utf8'))); } catch (e) { /* vazio */ }
  let t = null;
  const flush = () => { clearTimeout(t); t = setTimeout(() => {
    try { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(mem)); }
    catch (e) { console.error('Erro ao salvar:', e.message); }
  }, 1000); };
  store = {
    kind: 'arquivo',
    get: async (col, id) => (mem[col] || {})[id] || null,
    set: async (col, id, v) => { (mem[col] = mem[col] || {})[id] = v; flush(); },
    all: async (col) => mem[col] || {},
  };
  console.log('Armazenamento: arquivo local (data/cryptotex.json)');
})();

/* ---------- ajudantes ---------- */
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const rand = (n = 16) => crypto.randomBytes(n).toString('hex');
const hashPass = (pass, salt) => crypto.scryptSync(String(pass), salt, 32).toString('hex');
const sign = (id) => id + '.' + crypto.createHmac('sha256', SECRET).update(id).digest('hex');
const clean = (s, max) => String(s || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, max);
const int = (v) => { const n = Math.floor(Number(v)); return Number.isFinite(n) ? Math.min(Math.max(n, 0), 1e7) : 0; };
const publicName = (u) => u.nick || (() => { const p = u.name.split(/\s+/); return p[0] + (p[1] ? ' ' + p[1][0] + '.' : ''); })();
const userOut = (u) => ({ name: u.name, email: u.email, nick: publicName(u) });

function verify(token) {
  const [id, mac] = String(token || '').split('.');
  if (!id || !mac) return null;
  const good = sign(id).split('.')[1];
  if (mac.length !== good.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(good))) return null;
  return id;
}
async function auth(req, res, next) {
  const id = verify((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
  const user = id && await store.get('users', id);
  if (!user) return res.status(401).json({ erro: 'Faça login de novo' });
  req.user = user; next();
}
const hits = new Map();
function limit(max) {
  return (req, res, next) => {
    const k = req.ip + req.path, now = Date.now();
    const arr = (hits.get(k) || []).filter((t) => now - t < 60000);
    if (arr.length >= max) return res.status(429).json({ erro: 'Muitas tentativas. Espere um minuto.' });
    arr.push(now); hits.set(k, arr);
    if (hits.size > 10000) hits.clear();
    next();
  };
}
async function saveRanking(u) {
  const s = u.state || {};
  await store.set('ranking', u.id, { name: publicName(u), w: int(s.w), l: int(s.l), n: int(s.n), pnl: Math.round((Number(s.pnl) || 0) * 100) / 100, t: Date.now() });
  cache.at = 0;
}
let cache = { at: 0, rows: [] };

/* ---------- rotas ---------- */
app.get('/health', (req, res) => res.json({ ok: true, armazenamento: store.kind }));

app.post('/api/register', limit(8), async (req, res) => {
  try {
    const name = clean(req.body.name, 60), email = clean(req.body.email, 120).toLowerCase(), pass = String(req.body.pass || '');
    if (name.length < 2) return res.status(400).json({ erro: 'Digite seu nome' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ erro: 'E-mail inválido' });
    if (pass.length < 6) return res.status(400).json({ erro: 'A senha precisa ter pelo menos 6 caracteres' });
    const eh = sha(email);
    if (await store.get('emails', eh)) return res.status(409).json({ erro: 'Este e-mail já tem conta. Toque em Entrar.' });
    const id = rand(12), salt = rand(8);
    const user = { id, name, email, salt, h: hashPass(pass, salt), created: Date.now(), promo: clean(req.body.promo, 30), state: null };
    await store.set('users', id, user);
    await store.set('emails', eh, id);
    res.json({ token: sign(id), user: userOut(user) });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra criar a conta agora' }); }
});

app.post('/api/login', limit(10), async (req, res) => {
  try {
    const email = clean(req.body.login, 120).toLowerCase(), pass = String(req.body.pass || '');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ erro: 'Digite um e-mail válido' });
    const id = await store.get('emails', sha(email));
    const user = id && await store.get('users', id);
    if (!user || hashPass(pass, user.salt) !== user.h) return res.status(401).json({ erro: 'E-mail ou senha incorretos' });
    res.json({ token: sign(user.id), user: userOut(user), state: user.state || null });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra entrar agora' }); }
});

app.post('/api/state', auth, async (req, res) => {
  try {
    const st = req.body.state;
    if (!st || typeof st !== 'object' || JSON.stringify(st).length > 70000) return res.status(400).json({ erro: 'Dados inválidos' });
    req.user.state = st;
    await store.set('users', req.user.id, req.user);
    await saveRanking(req.user);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra salvar' }); }
});

app.post('/api/profile', auth, async (req, res) => {
  try {
    const nick = clean(req.body.nick, 18);
    if (nick.length < 2) return res.status(400).json({ erro: 'Apelido muito curto' });
    req.user.nick = nick;
    await store.set('users', req.user.id, req.user);
    await saveRanking(req.user);
    res.json({ user: userOut(req.user) });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra salvar' }); }
});

app.post('/api/password', auth, limit(6), async (req, res) => {
  try {
    const u = req.user, oldP = String(req.body.old || ''), newP = String(req.body.pass || '');
    if (hashPass(oldP, u.salt) !== u.h) return res.status(401).json({ erro: 'Senha atual incorreta' });
    if (newP.length < 6) return res.status(400).json({ erro: 'A nova senha precisa ter pelo menos 6 caracteres' });
    u.salt = rand(8); u.h = hashPass(newP, u.salt);
    await store.set('users', u.id, u);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra trocar a senha' }); }
});

app.get('/api/ranking', async (req, res) => {
  try {
    if (Date.now() - cache.at > 5000) {
      const all = await store.all('ranking');
      cache.rows = Object.entries(all).map(([id, r]) => ({ id: sha(id).slice(0, 12), name: r.name, w: r.w, l: r.l, n: r.n, pnl: r.pnl }))
        .sort((a, b) => b.w - a.w).slice(0, 500);
      cache.at = Date.now();
    }
    res.set('Cache-Control', 'no-store').json({ rows: cache.rows });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra ler o ranking' }); }
});

app.get('/api/me', auth, (req, res) => res.json({ user: userOut(req.user), me: sha(req.user.id).slice(0, 12) }));

app.listen(PORT, () => console.log('Cryptotex no ar na porta ' + PORT));
