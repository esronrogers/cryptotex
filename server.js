// Cryptotex — servidor (versão final: CPF, ZPIX, webhook com HMAC e idempotência)
const express = require('express');
const path = require('path');
const fs = require('fs');
const https = require('https');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET || 'cryptotex-troque-este-segredo';

const EMAIL_USER = (process.env.EMAIL_USER || '').trim();
const EMAIL_PASS = (process.env.EMAIL_PASS || '').replace(/\s+/g, '');
const BREVO_KEY  = (process.env.BREVO_API_KEY || '').trim();
const FROM_EMAIL = ((process.env.EMAIL_FROM || '').trim() || EMAIL_USER);
const FROM_NAME  = 'Cryptotex';
const mailer = (EMAIL_USER && EMAIL_PASS)
  ? nodemailer.createTransport({ service: 'gmail', auth: { user: EMAIL_USER, pass: EMAIL_PASS } })
  : null;
const EMAIL_ON = !!(BREVO_KEY && FROM_EMAIL) || !!mailer;
const baseOf = (req) => (process.env.BASE_URL ? process.env.BASE_URL.replace(/\/$/, '') : req.protocol + '://' + req.get('host'));

function mailShell(title, body) {
  return `<div style="background:#060503;padding:28px 0;font-family:Arial,sans-serif">
    <div style="max-width:460px;margin:0 auto;background:#111;border:1px solid #6a5212;border-radius:14px;overflow:hidden">
      <div style="background:linear-gradient(135deg,#3a2a08,#120d04);padding:22px;text-align:center">
        <div style="font-size:30px;font-weight:900;font-style:italic;color:#f6c343">CRYPTO<span style="color:#fff">TEX</span></div>
        <div style="font-size:12px;letter-spacing:3px;color:#b8ff2e;margin-top:4px">TRADE • INVEST • WIN</div>
      </div>
      <div style="padding:24px;color:#f1ead9;font-size:16px;line-height:1.5">
        <h2 style="color:#ffdf7a;margin:0 0 12px">${title}</h2>${body}
        <p style="color:#8a8478;font-size:13px;margin-top:22px">Simulador de trader com saldo fictício. Se você não pediu isto, pode ignorar este e-mail.</p>
      </div>
    </div></div>`;
}
const goldBtn = (href, label) => `<a href="${href}" style="display:inline-block;background:linear-gradient(180deg,#ffe68a,#e9a51a);color:#1a1100;font-weight:800;text-decoration:none;padding:13px 26px;border-radius:10px;font-size:17px">${label}</a>`;

function sendViaBrevo(to, subject, html) {
  return new Promise((resolve) => {
    const payload = JSON.stringify({ sender: { name: FROM_NAME, email: FROM_EMAIL }, to: [{ email: to }], subject, htmlContent: html });
    const req = https.request({
      method: 'POST', hostname: 'api.brevo.com', path: '/v3/smtp/email',
      headers: { 'api-key': BREVO_KEY, 'content-type': 'application/json', 'accept': 'application/json', 'content-length': Buffer.byteLength(payload) }
    }, (res) => {
      let b = ''; res.on('data', d => b += d);
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) return resolve(true);
        console.error('Erro ao enviar e-mail (Brevo ' + res.statusCode + '):', b.slice(0, 300));
        resolve(false);
      });
    });
    req.on('error', e => { console.error('Erro ao enviar e-mail (Brevo):', e.message); resolve(false); });
    req.setTimeout(15000, () => { req.destroy(new Error('timeout')); });
    req.write(payload); req.end();
  });
}
async function sendMail(to, subject, html) {
  if (BREVO_KEY && FROM_EMAIL) return sendViaBrevo(to, subject, html);
  if (mailer) {
    try { await mailer.sendMail({ from: '"Cryptotex" <' + EMAIL_USER + '>', to, subject, html }); return true; }
    catch (e) { console.error('Erro ao enviar e-mail:', e.message); return false; }
  }
  console.log('[e-mail desativado] ' + subject + ' -> ' + to); return false;
}
function page(title, msg, ok) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} · Cryptotex</title>
  <style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#060503;color:#f1ead9;font-family:Arial,sans-serif;padding:24px}
  .c{max-width:420px;text-align:center;background:#111;border:1px solid #6a5212;border-radius:16px;padding:28px}
  .lg{font-size:30px;font-weight:900;font-style:italic;color:#f6c343;margin-bottom:6px}.lg span{color:#fff}
  .ic{font-size:50px;margin:8px 0}h1{color:${ok ? '#1fd15a' : '#ff6b6b'};font-size:24px;margin:6px 0}
  p{color:#ddd;font-size:16px;line-height:1.5}a{display:inline-block;margin-top:18px;background:linear-gradient(180deg,#ffe68a,#e9a51a);color:#1a1100;font-weight:800;text-decoration:none;padding:13px 26px;border-radius:10px}
  input{width:100%;box-sizing:border-box;background:#060503;border:1px solid #6a5212;border-radius:10px;padding:13px;color:#f1ead9;font-size:16px;margin:8px 0}
  button{width:100%;background:linear-gradient(180deg,#ffe68a,#e9a51a);color:#1a1100;font-weight:800;border:0;border-radius:10px;padding:14px;font-size:17px;cursor:pointer;margin-top:6px}</style></head>
  <body><div class="c"><div class="lg">CRYPTO<span>TEX</span></div><div class="ic">${ok ? '✅' : '⚠️'}</div><h1>${title}</h1>${msg}</div></body></html>`;
}

app.disable('x-powered-by');
app.set('trust proxy', 1);
// ⚠️ Webhook precisa do raw body para validar HMAC — fica ANTES do express.json()
app.use('/api/webhook/pix', express.raw({ type: 'application/json', limit: '100kb' }));
app.use(express.json({ limit: '80kb' }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));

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
        del: async (col, id) => ref(col, id).remove(),
        all: async (col) => (await ref(col).once('value')).val() || {},
      };
      console.log('Armazenamento: Firebase');
      return;
    } catch (e) { console.error('Firebase falhou, usando arquivo:', e.message); }
  }
  const file = path.join(__dirname, 'data', 'cryptotex.json');
  let mem = { users: {}, emails: {}, ranking: {}, webhooks: {} };
  try { mem = Object.assign(mem, JSON.parse(fs.readFileSync(file, 'utf8'))); } catch (e) { }
  let t = null;
  const flush = () => { clearTimeout(t); t = setTimeout(() => {
    try { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(mem)); }
    catch (e) { console.error('Erro ao salvar:', e.message); }
  }, 1000); };
  store = {
    kind: 'arquivo',
    get: async (col, id) => (mem[col] || {})[id] || null,
    set: async (col, id, v) => { (mem[col] = mem[col] || {})[id] = v; flush(); },
    del: async (col, id) => { if (mem[col]) delete mem[col][id]; flush(); },
    all: async (col) => mem[col] || {},
  };
  console.log('Armazenamento: arquivo local (data/cryptotex.json)');
})();

const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const rand = (n = 16) => crypto.randomBytes(n).toString('hex');
const hashPass = (pass, salt) => crypto.scryptSync(String(pass), salt, 32).toString('hex');
const sign = (id) => id + '.' + crypto.createHmac('sha256', SECRET).update(id).digest('hex');
const clean = (s, max) => String(s || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, max);
const int = (v) => { const n = Math.floor(Number(v)); return Number.isFinite(n) ? Math.min(Math.max(n, 0), 1e7) : 0; };
const publicName = (u) => u.nick || (() => { const p = u.name.split(/\s+/); return p[0] + (p[1] ? ' ' + p[1][0] + '.' : ''); })();

function onlyDigits(s){ return String(s || '').replace(/\D/g, ''); }
function isValidCPF(cpf){
  cpf = onlyDigits(cpf);
  if (cpf.length !== 11) return false;
  if (/^(\d)\1{10}$/.test(cpf)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += parseInt(cpf[i], 10) * (10 - i);
  let d1 = (sum * 10) % 11; if (d1 === 10) d1 = 0;
  if (d1 !== parseInt(cpf[9], 10)) return false;
  sum = 0;
  for (let i = 0; i < 10; i++) sum += parseInt(cpf[i], 10) * (11 - i);
  let d2 = (sum * 10) % 11; if (d2 === 10) d2 = 0;
  if (d2 !== parseInt(cpf[10], 10)) return false;
  return true;
}

const userOut = (u) => ({ name: u.name, email: u.email, cpf: u.cpf || '', nick: publicName(u), verified: !!u.verified, emailOn: EMAIL_ON, admin: isAdmin(u) });

function verify(token) {
  const [id, mac] = String(token || '').split('.');
  if (!id || !mac) return null;
  const good = sign(id).split('.')[1];
  if (mac.length !== good.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(good))) return null;
  return id;
}
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
const isAdmin = (u) => !!u && (ADMIN_EMAILS.includes((u.email || '').toLowerCase()) || !!u.admin);
const isOwner = (u) => !!u && ADMIN_EMAILS.includes((u.email || '').toLowerCase());
const presence = new Map();
const ONLINE_MS = 90000;

async function auth(req, res, next) {
  const id = verify((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
  const user = id && await store.get('users', id);
  if (!user) return res.status(401).json({ erro: 'Faça login de novo' });
  if (user.blocked && !isAdmin(user)) return res.status(403).json({ erro: 'Conta bloqueada', bloqueada: true });
  const prev = presence.get(id);
  presence.set(id, { t: Date.now(), open: prev ? prev.open : 0 });
  req.user = user; next();
}
function adminAuth(req, res, next) {
  auth(req, res, () => { if (!isAdmin(req.user)) return res.status(403).json({ erro: 'Acesso só para administradores' }); next(); });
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

app.get('/health', (req, res) => res.json({ ok: true, armazenamento: store.kind }));

app.post('/api/register', limit(8), async (req, res) => {
  try {
    const name = clean(req.body.name, 60), email = clean(req.body.email, 120).toLowerCase(), pass = String(req.body.pass || '');
    const cpf = onlyDigits(req.body.cpf);
    if (name.length < 2) return res.status(400).json({ erro: 'Digite seu nome' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ erro: 'E-mail inválido' });
    if (pass.length < 8) return res.status(400).json({ erro: 'A senha precisa ter pelo menos 8 caracteres' });
    if (!isValidCPF(cpf)) return res.status(400).json({ erro: 'CPF inválido' });
    const eh = sha(email);
    if (await store.get('emails', eh)) return res.status(409).json({ erro: 'Este e-mail já tem conta. Toque em Entrar.' });
    const allUsers = await store.all('users');
    for (const u of Object.values(allUsers)) {
      if (u && u.cpf === cpf) return res.status(409).json({ erro: 'Este CPF já está cadastrado.' });
    }
    const id = rand(12), salt = rand(8);
    const user = { id, name, email, cpf, salt, h: hashPass(pass, salt), created: Date.now(), promo: clean(req.body.promo, 30), state: null, verified: !EMAIL_ON };
    await store.set('users', id, user);
    await store.set('emails', eh, id);
    if (EMAIL_ON) {
      const tok = rand(24);
      await store.set('verify', tok, id);
      const link = baseOf(req) + '/verify?token=' + tok;
      sendMail(email, 'Confirme seu e-mail na Cryptotex', mailShell('Confirme seu e-mail',
        `<p>Olá, ${clean(name, 60)}! Falta só um passo para ativar sua conta. Toque no botão abaixo:</p>
         <p style="text-align:center;margin:20px 0">${goldBtn(link, 'Confirmar meu e-mail')}</p>
         <p style="color:#9a9284;font-size:14px">Ou copie este endereço: ${link}</p>`));
    }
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
    if (user.blocked && !isAdmin(user)) return res.status(403).json({ erro: 'Esta conta está bloqueada. Fale com o suporte.' });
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
    if (newP.length < 8) return res.status(400).json({ erro: 'A nova senha precisa ter pelo menos 8 caracteres' });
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

app.get('/verify', async (req, res) => {
  try {
    const tok = String(req.query.token || '');
    const id = tok && await store.get('verify', tok);
    const user = id && await store.get('users', id);
    if (!user) return res.status(400).send(page('Link inválido ou expirado', '<p>Esse link de confirmação não vale mais. Entre no app e peça para reenviar.</p><a href="/">Abrir o Cryptotex</a>', false));
    user.verified = true;
    await store.set('users', id, user);
    await store.set('verify', tok, null);
    res.send(page('E-mail confirmado!', '<p>Sua conta está confirmada. Pode voltar ao jogo e aproveitar!</p><a href="/">Abrir o Cryptotex</a>', true));
  } catch (e) { console.error(e); res.status(500).send(page('Ops', '<p>Não deu pra confirmar agora. Tente de novo em instantes.</p><a href="/">Voltar</a>', false)); }
});

app.post('/api/resend', auth, limit(4), async (req, res) => {
  try {
    if (!EMAIL_ON) return res.json({ ok: false, erro: 'Envio de e-mail não está ligado.' });
    if (req.user.verified) return res.json({ ok: true, ja: true });
    const tok = rand(24);
    await store.set('verify', tok, req.user.id);
    const link = baseOf(req) + '/verify?token=' + tok;
    await sendMail(req.user.email, 'Confirme seu e-mail na Cryptotex', mailShell('Confirme seu e-mail',
      `<p>Toque no botão para confirmar sua conta:</p><p style="text-align:center;margin:20px 0">${goldBtn(link, 'Confirmar meu e-mail')}</p><p style="color:#9a9284;font-size:14px">Ou copie: ${link}</p>`));
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra reenviar' }); }
});

app.post('/api/forgot', limit(5), async (req, res) => {
  try {
    const email = clean(req.body.email, 120).toLowerCase();
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      const id = await store.get('emails', sha(email));
      const user = id && await store.get('users', id);
      if (user && EMAIL_ON) {
        const tok = rand(24);
        await store.set('resets', tok, { uid: id, exp: Date.now() + 3600000 });
        const link = baseOf(req) + '/reset?token=' + tok;
        await sendMail(email, 'Redefinir sua senha na Cryptotex', mailShell('Redefinir senha',
          `<p>Recebemos um pedido para redefinir sua senha. Toque no botão abaixo (o link vale por 1 hora):</p>
           <p style="text-align:center;margin:20px 0">${goldBtn(link, 'Criar nova senha')}</p>
           <p style="color:#9a9284;font-size:14px">Se não foi você, ignore este e-mail.</p>`));
      }
    }
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra enviar agora' }); }
});

app.get('/reset', async (req, res) => {
  const tok = clean(req.query.token || '', 48);
  const r = tok && await store.get('resets', tok);
  if (!r || r.exp < Date.now()) return res.status(400).send(page('Link expirado', '<p>Esse link de redefinição não vale mais (passou de 1 hora). Peça um novo no app.</p><a href="/">Abrir o Cryptotex</a>', false));
  res.send(page('Criar nova senha', `<p>Digite sua nova senha abaixo.</p>
    <form method="POST" action="/reset">
      <input type="hidden" name="token" value="${tok.replace(/[^a-f0-9]/g, '')}">
      <input type="password" name="pass" placeholder="Nova senha (mín. 8)" minlength="8" required>
      <button type="submit">Salvar nova senha</button>
    </form>`, true));
});
app.post('/reset', express.urlencoded({ extended: false }), async (req, res) => {
  try {
    const tok = clean(req.body.token || '', 48), pass = String(req.body.pass || '');
    const r = tok && await store.get('resets', tok);
    if (!r || r.exp < Date.now()) return res.status(400).send(page('Link expirado', '<p>Esse link não vale mais. Peça um novo no app.</p><a href="/">Abrir o Cryptotex</a>', false));
    if (pass.length < 8) return res.status(400).send(page('Senha curta', '<p>A senha precisa ter pelo menos 8 caracteres. Volte e tente de novo.</p><a href="javascript:history.back()">Voltar</a>', false));
    const user = await store.get('users', r.uid);
    if (!user) return res.status(400).send(page('Conta não encontrada', '<p>Não achamos essa conta.</p><a href="/">Voltar</a>', false));
    user.salt = rand(8); user.h = hashPass(pass, user.salt);
    await store.set('users', user.id, user);
    await store.set('resets', tok, null);
    res.send(page('Senha alterada!', '<p>Sua nova senha está valendo. Volte ao app e entre com ela.</p><a href="/">Abrir o Cryptotex</a>', true));
  } catch (e) { console.error(e); res.status(500).send(page('Ops', '<p>Não deu pra trocar a senha agora.</p><a href="/">Voltar</a>', false)); }
});

app.post('/api/ping', auth, (req, res) => {
  presence.set(req.user.id, { t: Date.now(), open: int(req.body && req.body.open) });
  res.json({ ok: true });
});

function countLive() {
  const now = Date.now(); let online = 0, operando = 0;
  presence.forEach((p) => { if (now - p.t < ONLINE_MS) { online++; if (p.open > 0) operando++; } });
  return { online, operando };
}
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

app.get('/api/admin/overview', adminAuth, async (req, res) => {
  try {
    const users = await store.all('users');
    const total = Object.keys(users).length;
    const live = countLive();
    res.set('Cache-Control', 'no-store').json({ total, online: live.online, operando: live.operando, you: { name: req.user.name, owner: isOwner(req.user) } });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Erro ao carregar' }); }
});

app.get('/api/admin/users', adminAuth, async (req, res) => {
  try {
    const users = await store.all('users'), now = Date.now();
    const list = Object.values(users).filter(Boolean).map((u) => {
      const p = presence.get(u.id), on = p && (now - p.t < ONLINE_MS), st = u.state || {};
      return {
        name: u.name, email: u.email, cpf: u.cpf || '', nick: publicName(u), created: u.created || 0,
        verified: !!u.verified, admin: isAdmin(u), owner: isOwner(u), blocked: !!u.blocked,
        online: !!on, operando: !!(on && p.open > 0), abertas: on && p.open > 0 ? p.open : 0,
        saldo: Math.round(Number(st.bal) || 0), n: int(st.n), w: int(st.w),
      };
    }).sort((a, b) => (b.online - a.online) || (b.created - a.created));
    res.set('Cache-Control', 'no-store').json({ users: list.slice(0, 1000) });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Erro ao listar' }); }
});

async function findByEmail(email) {
  const id = await store.get('emails', sha(email));
  const user = id && await store.get('users', id);
  return user ? { id, user } : null;
}

app.post('/api/admin/block', adminAuth, async (req, res) => {
  try {
    const email = clean(req.body.email, 120).toLowerCase(), blocked = !!req.body.blocked;
    const f = await findByEmail(email);
    if (!f) return res.status(404).json({ erro: 'Conta não encontrada' });
    if (isOwner(f.user)) return res.status(400).json({ erro: 'Não dá para bloquear um dono' });
    f.user.blocked = blocked;
    await store.set('users', f.id, f.user);
    res.json({ ok: true, blocked });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra salvar' }); }
});

app.post('/api/admin/delete', adminAuth, async (req, res) => {
  try {
    const email = clean(req.body.email, 120).toLowerCase();
    const f = await findByEmail(email);
    if (!f) return res.status(404).json({ erro: 'Conta não encontrada' });
    if (isOwner(f.user)) return res.status(400).json({ erro: 'Não dá para excluir um dono' });
    if (f.id === req.user.id) return res.status(400).json({ erro: 'Você não pode excluir a sua própria conta' });
    await store.del('users', f.id);
    await store.del('emails', sha(email));
    await store.del('ranking', f.id);
    presence.delete(f.id);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra excluir' }); }
});

app.post('/api/admin/promote', adminAuth, async (req, res) => {
  try {
    const email = clean(req.body.email, 120).toLowerCase(), makeAdmin = !!req.body.admin;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ erro: 'E-mail inválido' });
    const id = await store.get('emails', sha(email));
    const user = id && await store.get('users', id);
    if (!user) return res.status(404).json({ erro: 'Não existe conta com esse e-mail' });
    if (!makeAdmin && ADMIN_EMAILS.includes(email)) return res.status(400).json({ erro: 'Esse admin é fixo (definido no servidor) e não pode ser removido aqui' });
    user.admin = makeAdmin;
    await store.set('users', id, user);
    res.json({ ok: true, admin: isAdmin(user) });
  } catch (e) { console.error(e); res.status(500).json({ erro: 'Não deu pra salvar' }); }
});

/* =========================================
   INTEGRAÇÃO ZPIX - CARTEIRA REAL E DEPÓSITO
   ========================================= */

async function zpixRequest(endpoint, body) {
  const payload = new URLSearchParams(body).toString();
  const res = await fetch('https://zpix.app' + endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Accept': 'application/json'
    },
    body: payload
  });
  let data = {};
  try { data = await res.json(); } catch (e) { data = {}; }
  if (!res.ok) {
    console.error('ZPIX respondeu', res.status, JSON.stringify(data));
    throw new Error((data.error && data.error.message) || data.message || data.erro || ('Erro na ZPIX (' + res.status + ')'));
  }
  return data;
}

app.get('/api/wallet', auth, async (req, res) => {
  try {
    if (!req.user.wallet) req.user.wallet = { saldo: 0, transactions: [] };
    if (!req.user.wallet.transactions) req.user.wallet.transactions = [];
    await store.set('users', req.user.id, req.user);
    res.json({ wallet: req.user.wallet });
  } catch (e) {
    res.status(500).json({ erro: 'Erro ao buscar carteira' });
  }
});

app.post('/api/deposit', auth, async (req, res) => {
  try {
    const valor = Number(req.body.valor);
    if (isNaN(valor) || valor < 20) return res.status(400).json({ erro: 'O valor mínimo para depósito é R$ 20,00' });
    if (valor > 5000) return res.status(400).json({ erro: 'O valor máximo por depósito é R$ 5.000,00' });

    if (!req.user.wallet) req.user.wallet = { saldo: 0, transactions: [] };
    if (!req.user.wallet.transactions) req.user.wallet.transactions = [];

    const txid = crypto.randomBytes(16).toString('hex');

    const zpixData = await zpixRequest('/v3/pix/qrcode', {
      client_id: process.env.ZPIX_CLIENT_ID,
      client_secret: process.env.ZPIX_CLIENT_SECRET,
      nome: req.user.name,
      cpf: req.user.cpf || '00000000000',
      valor: valor.toFixed(2),
      descricao: 'Deposito Cryptotex',
      urlnoty: baseOf(req) + '/api/webhook/pix'
    });

    console.log('ZPIX devolveu:', JSON.stringify(zpixData));

    // ✅ Salva o transactionId da ZPIX (é a chave que o webhook usa para achar a transação)
    const zpixTxId = zpixData.transactionId || (zpixData.data && zpixData.data.transaction_id) || '';
    const copiaECola = zpixData.qrcode || zpixData.pixCopiaECola || zpixData.pix_copy_and_paste || '';
    const qrCodeBase64 = zpixData.qrCodeImage || zpixData.qr_code_image || zpixData.base64 || '';

    req.user.wallet.transactions.unshift({
      id: txid,
      zpix_txid: zpixTxId,
      tipo: 'deposito',
      valor: valor,
      status: 'pendente',
      data: Date.now(),
      qrcode: qrCodeBase64,
      copiaecola: copiaECola
    });

    await store.set('users', req.user.id, req.user);

    res.json({
      sucesso: true,
      txid: txid,
      qrcode: qrCodeBase64,
      copiaecola: copiaECola
    });

  } catch (e) {
    console.error('Erro no depósito ZPIX:', e.message);
    res.status(500).json({ erro: 'Não foi possível gerar o Pix. Tente novamente.' });
  }
});

app.post('/api/withdraw', auth, async (req, res) => {
  try {
    const valor = Number(req.body.valor);
    const cpf = onlyDigits(req.body.cpf);
    const chave = onlyDigits(req.body.chave);

    if (isNaN(valor) || valor < 20) return res.status(400).json({ erro: 'O valor mínimo para saque é R$ 20,00' });
    if (!isValidCPF(cpf)) return res.status(400).json({ erro: 'CPF inválido' });
    if (chave !== cpf) return res.status(400).json({ erro: 'A chave Pix deve ser o seu CPF' });
    if (!req.user.cpf || cpf !== req.user.cpf) return res.status(400).json({ erro: 'O CPF informado não é o mesmo do cadastro' });

    if (!req.user.wallet) req.user.wallet = { saldo: 0, transactions: [] };
    if (!req.user.wallet.transactions) req.user.wallet.transactions = [];
    if (valor > req.user.wallet.saldo) return res.status(400).json({ erro: 'Saldo insuficiente' });

    const txid = crypto.randomBytes(16).toString('hex');

    const zpixData = await zpixRequest('/v3/pix/payment', {
      client_id: process.env.ZPIX_CLIENT_ID,
      client_secret: process.env.ZPIX_CLIENT_SECRET,
      nome: req.user.name,
      cpf: req.user.cpf,
      valor: valor.toFixed(2),
      chave_pix: chave,
      descricao: 'Saque Cryptotex',
      urlnoty: baseOf(req) + '/api/webhook/pix'
    });

    console.log('ZPIX saque devolveu:', JSON.stringify(zpixData));

    const zpixTxId = zpixData.transactionId || (zpixData.data && zpixData.data.transaction_id) || '';

    req.user.wallet.saldo -= valor;
    req.user.wallet.transactions.unshift({
      id: txid,
      zpix_txid: zpixTxId,
      tipo: 'saque',
      valor: valor,
      status: 'pendente',
      data: Date.now()
    });

    await store.set('users', req.user.id, req.user);

    res.json({ sucesso: true, txid: txid });

  } catch (e) {
    console.error('Erro no saque ZPIX:', e.message);
    res.status(500).json({ erro: 'Não foi possível processar o saque. Tente novamente.' });
  }
});

/* =========================================
   WEBHOOK ZPIX (valida HMAC, idempotência, credita saldo)
   ========================================= */

app.get('/api/webhook/pix', (req, res) => res.json({ ok: true, message: 'Zpix webhook endpoint' }));

app.post('/api/webhook/pix', async (req, res) => {
  try {
    const rawBody = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : (typeof req.body === 'string' ? req.body : '');
    const sig = String(req.headers['x-webhook-signature'] || '');
    const ts = parseInt(req.headers['x-webhook-timestamp'] || '0', 10);
    const eventHeader = String(req.headers['x-webhook-event'] || '').toLowerCase().trim();
    const webhookId = String(req.headers['x-webhook-id'] || '');

    const WEBHOOK_SECRET = process.env.ZPIX_CLIENT_SECRET || '';
    if (!WEBHOOK_SECRET) {
      console.error('Webhook: ZPIX_CLIENT_SECRET não configurado');
      return res.status(500).json({ error: 'server misconfigured' });
    }

    // Janela anti-replay ±5min
    if (ts > 0 && Math.abs(Math.floor(Date.now() / 1000) - ts) > 300) {
      console.error('Webhook: timestamp expirado', { ts });
      return res.status(401).json({ error: 'Timestamp expired' });
    }

    // Valida HMAC sobre o raw body
    const expected = crypto.createHmac('sha256', WEBHOOK_SECRET).update(rawBody).digest('hex');
    let sigOk = false;
    try {
      const a = Buffer.from(expected, 'utf8'), b = Buffer.from(sig, 'utf8');
      sigOk = a.length === b.length && crypto.timingSafeEqual(a, b);
    } catch (e) { sigOk = false; }
    if (!sigOk) {
      console.error('Webhook: assinatura inválida', { sig });
      return res.status(401).json({ error: 'Invalid signature' });
    }

    let payload = {};
    try { payload = JSON.parse(rawBody); } catch (e) { payload = {}; }

    const event = eventHeader || String(payload.event || '').toLowerCase().trim();
    const data = (payload && typeof payload.data === 'object' && payload.data) || {};
    const zpixTxId = String(data.transaction_id || payload.transaction_id || '');

    console.log('Webhook ZPIX:', { event, zpixTxId, webhookId });

    // Idempotência: se já processamos esse webhook, responde 200 sem repetir
    const idemKey = webhookId || ('tx:' + zpixTxId + ':' + event);
    const prev = await store.get('webhooks', idemKey);
    if (prev) {
      console.log('Webhook já processado:', idemKey);
      return res.status(200).json({ received: true, duplicate: true });
    }

    // Busca o usuário dono da transação (percorre os usuários)
    async function findUserByTxId(txid) {
      const users = await store.all('users');
      for (const id of Object.keys(users)) {
        const u = users[id];
        if (!u || !u.wallet || !u.wallet.transactions) continue;
        const tx = u.wallet.transactions.find(t => t.zpix_txid === txid || t.id === txid);
        if (tx) return { userId: id, user: u, tx };
      }
      return null;
    }

    if (event === 'cashin.confirmed') {
      const found = zpixTxId && await findUserByTxId(zpixTxId);
      if (!found) {
        console.error('Webhook cashin.confirmed: transação não encontrada', zpixTxId);
        await store.set('webhooks', idemKey, { event, zpixTxId, at: Date.now(), status: 'not_found' });
        return res.status(200).json({ received: true, not_found: true });
      }
      const { userId, user, tx } = found;
      if (tx.status === 'pago') {
        await store.set('webhooks', idemKey, { event, zpixTxId, at: Date.now(), status: 'already_paid' });
        return res.status(200).json({ received: true, already_paid: true });
      }
      // Credita o valor
      const valor = Number(data.amount || tx.valor || 0);
      if (!user.wallet) user.wallet = { saldo: 0, transactions: [] };
      user.wallet.saldo = Number(user.wallet.saldo || 0) + valor;
      tx.status = 'pago';
      tx.pago_em = Date.now();
      await store.set('users', userId, user);
      await store.set('webhooks', idemKey, { event, zpixTxId, at: Date.now(), status: 'paid', valor });
      console.log('Depósito creditado:', { userId, valor, saldo: user.wallet.saldo });
      return res.status(200).json({ received: true, credited: true });
    }

    if (event === 'cashout.confirmed') {
      const found = zpixTxId && await findUserByTxId(zpixTxId);
      if (found) {
        const { userId, user, tx } = found;
        tx.status = 'pago';
        tx.pago_em = Date.now();
        await store.set('users', userId, user);
      }
      await store.set('webhooks', idemKey, { event, zpixTxId, at: Date.now(), status: 'confirmed' });
      return res.status(200).json({ received: true });
    }

    if (event === 'cashout.failed') {
      const found = zpixTxId && await findUserByTxId(zpixTxId);
      if (found) {
        const { userId, user, tx } = found;
        // Devolve o saldo que foi debitado
        const valor = Number(tx.valor || 0);
        if (!user.wallet) user.wallet = { saldo: 0, transactions: [] };
        user.wallet.saldo = Number(user.wallet.saldo || 0) + valor;
        tx.status = 'falhou';
        tx.falhou_em = Date.now();
        await store.set('users', userId, user);
      }
      await store.set('webhooks', idemKey, { event, zpixTxId, at: Date.now(), status: 'failed' });
      return res.status(200).json({ received: true });
    }

    // Evento desconhecido — registra e responde 200 (para não gerar retry)
    await store.set('webhooks', idemKey, { event, zpixTxId, at: Date.now(), status: 'ignored' });
    return res.status(200).json({ received: true, event });

  } catch (e) {
    console.error('Erro no webhook:', e);
    return res.status(200).json({ received: true, error: true });
  }
});

app.listen(PORT, () => console.log('Cryptotex no ar na porta ' + PORT));
