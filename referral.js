// Cryptotex — Programa "Indique e Ganhe R$ 50"
//
// Regras (regulamento enviado pelo dono em 16/12/2026):
//  INDICADO  — conta nova (pelo link), depósito mínimo de R$ 100 e movimentação de R$ 100 (100% dos R$ 100 que contam;
//              se depositar R$ 300, contam só R$ 100). Ganhando, perdendo ou empatando. Conta uma vez só.
//  INDICADOR — conta válida e verificada (e-mail + CPF, não bloqueada). Se ele depositou, precisa ter movimentado 100%
//              do que depositou; se nunca depositou, basta estar verificado (pode trabalhar só indicando).
//              Não pode usar contas duplicadas ou próprias (antifraude automático: CPF único, mesmo aparelho).
//  RECOMPENSA — R$ 50 por indicação válida, creditados SÓ depois que os dois cumprirem os requisitos, na
//              CARTEIRA PROMOCIONAL do indicador. O bônus pode ser usado em operações e precisa de movimentação
//              de 12x (R$ 600 operados, ganhando ou perdendo) antes de poder ser sacado (regra de 18/12/2026, à tarde).
//  SAQUE ANTES DE COMPLETAR A MOVIMENTAÇÃO (qualquer bônus): o cliente é avisado do valor exato e, se confirmar,
//              perde o bônus e o lucro feito desde que pegou o bônus; o dinheiro que ele depositou continua dele.
//  O dono pode bloquear/desbloquear uma indicação no Painel do Dono (opcional).

const crypto = require('crypto');

const REWARD = 50;          // R$ por indicação aprovada
const MIN_DEPOSIT = 100;    // depósito mínimo do amigo
const PROMO_ROLL = 12;      // o bônus de indicação precisa ser movimentado 12x (R$ 600) antes de poder ser sacado
// Bônus de boas-vindas (regra de 18/12/2026): 100% nos 3 primeiros depósitos de R$ 100 ou mais, até R$ 1.000
// de bônus em cada um (até R$ 3.000 somando os 3), por pessoa (CPF). Cai na carteira promocional e cada bônus
// precisa de movimentação de 12x o valor dele (valor operado, ganhando ou perdendo) para poder ser sacado.
const WELCOME_MIN = 100, WELCOME_MAX = 1000, WELCOME_COUNT = 3, WELCOME_ROLL = 12;
// Guarda quanto do saldo é dinheiro do próprio cliente quando começa um bônus (para o saque antecipado).
const startBase = (x) => { if (!((x.promoNeed || 0) > 0)) x.promoBase = money(x.saldo || 0); };
const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // sem 0/O/1/I para não confundir

const money = (v) => Math.round((Number(v) || 0) * 100) / 100;
const now = () => Date.now();
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const txList = (w) => (w && Array.isArray(w.transactions) ? w.transactions : Object.values((w && w.transactions) || {}));
const paidDeps = (w) => txList(w).filter((t) => t && t.tipo === 'deposito' && t.status === 'pago').sort((a, b) => (a.pago_em || a.data || 0) - (b.pago_em || b.data || 0));
// Requisitos de quem indicou: conta verificada e movimentação >= 100% do que ele depositou.
function referrerStatus(u, w) {
  const deposito = money(paidDeps(w).reduce((t, x) => t + money(x.valor), 0)), mov = money(w && w.mov);
  const verificado = !!(u && u.verified && u.cpf && !u.blocked);
  return { verificado, deposito, mov, falta: money(Math.max(0, deposito - mov)), ok: verificado && mov >= deposito };
}
const firstName = (n) => { const p = String(n || '').trim().split(/\s+/); return (p[0] || 'Amigo') + (p[1] ? ' ' + p[1][0] + '.' : ''); };

const STATUS = {
  cadastrado: 'Cadastro realizado',
  deposito: 'Depósito confirmado · movimentação pendente',
  verificacao: 'Aguardando confirmação do cadastro',
  indicador: 'Amigo concluiu · falta você cumprir sua movimentação',
  recusado: 'Não aprovada pelo antifraude',
  pago: 'Depósito e movimentação confirmados',
  bloqueado: 'Em análise pela equipe',
};

// Antifraude automático: rede (IP) e aparelho de cada conta, guardados como hash (não guarda o IP em si).
const MAX_TRACE = 8;
function trace(user, req) {
  const ip = String(req.ip || '').replace(/^::ffff:/, '');
  const dev = String((req.body && req.body.dev) || '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 40);
  let changed = false;
  const add = (field, raw) => {
    if (!raw) return;
    const h = sha('tr:' + raw).slice(0, 24), arr = Array.isArray(user[field]) ? user[field] : [];
    if (arr.includes(h)) return;
    user[field] = arr.concat(h).slice(-MAX_TRACE); changed = true;
  };
  add('ips', ip); add('devs', dev);
  return changed;
}
const overlap = (a, b) => (Array.isArray(a) ? a : []).some((x) => (Array.isArray(b) ? b : []).includes(x));
// Mesmo APARELHO de quem indicou = autoindicação → recusa sozinho, sem precisar do dono.
// Mesma rede (Wi-Fi) sozinha NÃO recusa: irmãos, primos e amigos podem usar a mesma internet.
const suspicious = (friend, referrer) => overlap(friend.devs, referrer.devs);
// Rede: NÃO recusa nada (pode criar quantas contas quiser no mesmo Wi-Fi). Só conta quantas contas
// foram criadas em cada rede (30 dias) e mostra um alerta no Painel do Dono, para ele bloquear quem abusar.
const NET_ALERT = 3, NET_WINDOW = 30 * 24 * 60 * 60 * 1000;

function register(app, { store, auth, adminAuth, isOwner, baseOf }) {
  // Conta quantas contas foram criadas na mesma rede (chamado em TODO cadastro, com ou sem indicação).
  async function countNet(user, req) {
    try {
      const ip = String(req.ip || '').replace(/^::ffff:/, '');
      if (!ip) return 0;
      const key = sha('net:' + ip).slice(0, 32);
      const r = await store.update('netregs', key, (cur) => {
        const list = (cur && Array.isArray(cur.list) ? cur.list : []).filter((x) => x && now() - x.t < NET_WINDOW);
        if (!list.some((x) => x.u === user.id)) list.push({ u: user.id, t: now() });
        return { list: list.slice(-50) };
      });
      user.regNet = key;
      user.netCount = r.value && r.value.list ? r.value.list.length : 0;
      return user.netCount;
    } catch (e) { console.error('[indicação:rede]', e.message); return 0; }
  }

  // ---------- código exclusivo de cada usuário ----------
  async function ensureCode(user) {
    if (user.refCode) return user.refCode;
    for (let i = 0; i < 20; i++) {
      const code = Array.from(crypto.randomBytes(6), (b) => ALPHA[b % ALPHA.length]).join('');
      const r = await store.update('refcodes', code, (cur) => (cur ? undefined : user.id));
      if (r.committed) {
        const fresh = (await store.get('users', user.id)) || user;
        fresh.refCode = code;
        await store.set('users', user.id, fresh);
        user.refCode = code;
        return code;
      }
    }
    throw new Error('Não foi possível gerar o código de indicação');
  }

  // ---------- no cadastro: liga o amigo a quem indicou ----------
  async function onRegister(user, refCode) {
    try {
      const code = String(refCode || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
      if (!code || !user.cpf) return;
      const referrerId = await store.get('refcodes', code);
      if (!referrerId || referrerId === user.id) return; // código inválido ou autorreferência
      const referrer = await store.get('users', referrerId);
      if (!referrer || referrer.blocked || (referrer.cpf && referrer.cpf === user.cpf)) return;
      const key = sha('cpf:' + user.cpf);
      // Uma indicação por pessoa (CPF): se este CPF já foi indicado antes, não gera outra recompensa.
      const motivo = suspicious(user, referrer) ? 'conta criada no mesmo aparelho de quem indicou' : '';
      const r = await store.update('referrals', key, (cur) => cur ? undefined : {
        referrer: referrerId, referred: user.id, name: firstName(user.name), createdAt: now(), status: motivo ? 'recusado' : 'cadastrado',
        motivo, log: [{ t: now(), s: motivo ? 'recusado' : 'cadastrado' }],
      });
      if (motivo) console.warn('[indicação] recusada automaticamente (' + motivo + ')', { referrer: referrerId, referred: user.id });
      if (!r.committed) return;
      user.refBy = referrerId;
      await store.set('users', user.id, Object.assign((await store.get('users', user.id)) || user, { refBy: referrerId }));
      console.log('[indicação] cadastro ligado', { referrer: referrerId, referred: user.id });
    } catch (e) { console.error('[indicação:cadastro]', e.message); }
  }

  // ---------- confere os requisitos do amigo e paga o indicador ----------
  async function check(userId) {
    try {
      const user = await store.get('users', userId);
      if (!user || !user.refBy || !user.cpf) return;
      const key = sha('cpf:' + user.cpf);
      const rec = await store.get('referrals', key);
      if (!rec || rec.referred !== userId || ['pago', 'bloqueado', 'recusado'].includes(rec.status)) return;
      // Antifraude automático também na hora de pagar (o amigo pode ter entrado depois pelo aparelho/rede de quem indicou).
      const referrer = await store.get('users', rec.referrer);
      if (!referrer || referrer.blocked || suspicious(user, referrer)) {
        await store.update('referrals', key, (cur) => {
          if (!cur || cur.status === 'pago' || cur.status === 'recusado') return undefined;
          cur.status = 'recusado'; cur.motivo = !referrer || referrer.blocked ? 'conta de quem indicou bloqueada' : 'mesmo aparelho de quem indicou';
          cur.log = (cur.log || []).concat({ t: now(), s: 'recusado', auto: true }); return cur;
        });
        console.warn('[indicação] recusada automaticamente', { referrer: rec.referrer, referred: userId });
        return;
      }
      const [w, rw] = await Promise.all([store.get('wallets', userId), store.get('wallets', rec.referrer)]);
      // Amigo: um depósito de pelo menos R$ 100 e movimentação de R$ 100 (100% dos R$ 100 que contam para a promoção).
      // Se depositar R$ 300, contam só R$ 100. Pode depositar quantas vezes quiser: a indicação conta uma vez só.
      const dep = paidDeps(w || {}).find((t) => money(t.valor) >= MIN_DEPOSIT);
      const meta = MIN_DEPOSIT, mov = money((w || {}).mov);
      const depOk = !!dep, movOk = depOk && mov >= meta;
      const verOk = !!user.verified && !!user.cpf;
      // Quem indicou: conta verificada e movimentação de 100% do que depositou.
      const refOk = referrerStatus(referrer, rw || {}).ok;
      const want = !depOk ? 'cadastrado' : !movOk ? 'deposito' : !verOk ? 'verificacao' : !refOk ? 'indicador' : 'pagar';
      const prog = { mov: Math.min(mov, meta), meta };
      if (want !== 'pagar') {
        await store.update('referrals', key, (cur) => {
          if (!cur || ['pago', 'bloqueado', 'recusado'].includes(cur.status)) return undefined;
          if (cur.status === want && cur.prog && cur.prog.mov === prog.mov && cur.prog.meta === prog.meta) return undefined;
          if (cur.status !== want) cur.log = (cur.log || []).concat({ t: now(), s: want });
          cur.status = want; cur.prog = prog; return cur;
        });
        return;
      }
      // Trava atômica: só um processo consegue marcar como pago.
      const claim = await store.update('referrals', key, (cur) => {
        if (!cur || ['pago', 'bloqueado', 'recusado'].includes(cur.status)) return undefined;
        cur.status = 'pago'; cur.paidAt = now(); cur.reward = REWARD; cur.prog = prog;
        cur.log = (cur.log || []).concat({ t: now(), s: 'pago' }); return cur;
      });
      if (!claim.committed) return;
      await store.update('wallets', rec.referrer, (cur) => {
        const x = cur ? JSON.parse(JSON.stringify(cur)) : { saldo: 0, transactions: [] };
        x.transactions = Array.isArray(x.transactions) ? x.transactions : Object.values(x.transactions || {});
        // Carteira promocional: o bônus entra no saldo para operar, mas só pode ser sacado depois de movimentar 12x ele.
        startBase(x);
        x.saldo = money((x.saldo || 0) + REWARD);
        x.promo = money((x.promo || 0) + REWARD);
        x.promoNeed = money((x.promoNeed || 0) + REWARD * PROMO_ROLL);
        x.transactions.unshift({ id: 'ref_' + key.slice(0, 16), tipo: 'bonus', valor: REWARD, status: 'pago', data: now(), desc: 'Indicação aprovada: ' + rec.name + ' (carteira promocional)' });
        if (x.transactions.length > 200) x.transactions = x.transactions.slice(0, 200);
        return x;
      });
      console.log('[indicação] recompensa paga', { referrer: rec.referrer, referred: userId, valor: REWARD });
    } catch (e) { console.error('[indicação:check]', e.message); }
  }

  // ---------- bônus de boas-vindas (chamado quando um depósito é confirmado) ----------
  async function welcome(userId, txid) {
    try {
      const user = await store.get('users', userId);
      if (!user || !user.cpf || user.blocked) return;
      const w = (await store.get('wallets', userId)) || {};
      const deps = paidDeps(w), t = deps.find((x) => x.id === txid);
      if (!t || money(t.valor) < WELCOME_MIN) return;
      if (t.bonus === false) return; // o cliente não aceitou os créditos de bônus neste depósito (opcional desde 18/12/2026)
      const bonus = money(Math.min(money(t.valor), WELCOME_MAX));
      // Até 3 bônus por pessoa (CPF), para sempre — mesmo apagando e refazendo a conta. Cada depósito conta uma vez só.
      let nth = 0;
      const claim = await store.update('welcome', sha('cpf:' + user.cpf), (cur) => {
        const c = !cur ? { n: 0, txs: [], total: 0 } : Array.isArray(cur.txs) ? cur : { n: 1, txs: [cur.tx], total: money(cur.bonus), user: cur.user }; // registro antigo (1 bônus)
        if (c.txs.includes(txid) || c.n >= WELCOME_COUNT) return undefined;
        c.n += 1; c.txs = c.txs.concat(txid); c.total = money((c.total || 0) + bonus); c.user = userId; c.t = now(); nth = c.n;
        return c;
      });
      if (!claim.committed) return;
      await store.update('wallets', userId, (cur) => {
        const x = cur ? JSON.parse(JSON.stringify(cur)) : { saldo: 0, transactions: [] };
        x.transactions = Array.isArray(x.transactions) ? x.transactions : Object.values(x.transactions || {});
        startBase(x);
        x.saldo = money((x.saldo || 0) + bonus);
        x.promo = money((x.promo || 0) + bonus);
        x.promoNeed = money((x.promoNeed || 0) + bonus * WELCOME_ROLL);
        x.transactions.unshift({ id: 'wel_' + String(txid).slice(0, 16), tipo: 'bonus', valor: bonus, status: 'pago', data: now(), desc: 'Bônus de boas-vindas 100% (' + nth + 'º depósito) · movimentar 12x para sacar' });
        if (x.transactions.length > 200) x.transactions = x.transactions.slice(0, 200);
        return x;
      });
      console.log('[bônus] boas-vindas creditado', { userId, deposito: t.valor, bonus });
    } catch (e) { console.error('[bônus:boas-vindas]', e.message); }
  }

  // Situação dos bônus da pessoa (para a carteira e a página de promoções).
  app.get('/api/bonus', auth, async (req, res) => {
    try {
      const [w, wel] = await Promise.all([store.get('wallets', req.user.id), req.user.cpf ? store.get('welcome', sha('cpf:' + req.user.cpf)) : null]);
      const x = w || {}, ativo = (x.promoNeed || 0) > 0;
      res.set('Cache-Control', 'no-store').json({
        promo: { saldo: ativo ? money(Math.min(x.promo || 0, x.saldo || 0)) : 0, falta: money(x.promoNeed || 0), sacavel: money(Math.max(0, (x.saldo || 0) - (ativo ? Math.min(x.promo || 0, x.saldo || 0) : 0))) },
        boasVindas: (() => { const n = !wel ? 0 : Array.isArray(wel.txs) ? wel.n : 1, valor = !wel ? 0 : Array.isArray(wel.txs) ? money(wel.total) : money(wel.bonus);
          return { recebidos: n, restantes: Math.max(0, WELCOME_COUNT - n), recebido: n >= WELCOME_COUNT, valor, regras: { minimo: WELCOME_MIN, maximo: WELCOME_MAX, depositos: WELCOME_COUNT, percentual: 100, movimentacao: WELCOME_ROLL } }; })(),
        indicacao: { movimentacao: PROMO_ROLL },
      });
    } catch (e) { res.status(500).json({ erro: 'Não deu pra carregar seus bônus' }); }
  });

  // Chamado a cada depósito confirmado, operação encerrada ou e-mail confirmado.
  async function onActivity(userId) {
    await check(userId);
    try {
      const all = (await store.all('referrals')) || {};
      for (const r of Object.values(all)) if (r && r.referrer === userId && r.status === 'indicador') await check(r.referred);
    } catch (e) { console.error('[indicação:atividade]', e.message); }
  }

  // ---------- rotas do jogador ----------
  app.get('/api/referral', auth, async (req, res) => {
    try {
      const code = await ensureCode(req.user);
      const all = (await store.all('referrals')) || {};
      const mine = Object.values(all).filter((r) => r && r.referrer === req.user.id).sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
      const w = (await store.get('wallets', req.user.id)) || {};
      const pagos = mine.filter((r) => r.status === 'pago').length;
      const recusados = mine.filter((r) => r.status === 'recusado').length;
      const analise = mine.length - pagos - recusados;
      res.set('Cache-Control', 'no-store').json({
        code, link: baseOf(req) + '/app?ref=' + code,
        eu: referrerStatus(req.user, w),
        promo: { saldo: money(Math.min(w.promo || 0, w.saldo || 0)), falta: money(w.promoNeed || 0) },
        stats: { convidados: mine.length, aprovados: pagos, analise, recusados, ganho: money(pagos * REWARD), pendente: money(analise * REWARD) },
        lista: mine.slice(0, 100).map((r) => ({ nome: r.name, status: r.status, texto: STATUS[r.status] || r.status, data: r.createdAt, prog: r.prog || null })),
        regras: { recompensa: REWARD, deposito: MIN_DEPOSIT, movimentacao: '100% do depósito', promo: '100% do bônus' },
      });
    } catch (e) { console.error('[indicação]', e); res.status(500).json({ erro: 'Não deu pra carregar suas indicações' }); }
  });

  // ---------- painel do dono: revisão manual ----------
  app.get('/api/admin/referrals', adminAuth, async (req, res) => {
    try {
      const [all, users, nets] = await Promise.all([store.all('referrals'), store.all('users'), store.all('netregs')]);
      const netCount = (u) => { const n = u && u.regNet && (nets || {})[u.regNet]; return n && Array.isArray(n.list) ? n.list.filter((x) => x && now() - x.t < NET_WINDOW).length : 0; };
      const out = Object.entries(all || {}).map(([key, r]) => {
        const a = (users || {})[r.referrer] || {}, b = (users || {})[r.referred] || {}, rede = netCount(b);
        return { key, status: r.status, rede, alerta: rede >= NET_ALERT ? '⚠ ' + rede + ' contas criadas na mesma rede (30 dias)' : '', texto: (STATUS[r.status] || r.status) + (r.motivo ? ' — ' + r.motivo : ''), data: r.createdAt, pago: r.paidAt || 0,
          indicador: a.name || '?', indicadorEmail: a.email || '', amigo: b.name || r.name, amigoEmail: b.email || '' };
      }).sort((x, y) => (y.data || 0) - (x.data || 0));
      res.set('Cache-Control', 'no-store').json({ indicacoes: out.slice(0, 300) });
    } catch (e) { console.error('[admin/indicações]', e); res.status(500).json({ erro: 'Erro ao listar indicações' }); }
  });

  app.post('/api/admin/referrals/resolve', adminAuth, async (req, res) => {
    try {
      if (isOwner && !isOwner(req.user)) return res.status(403).json({ erro: 'Só o dono pode mexer nas indicações' });
      const key = String(req.body.key || ''), acao = String(req.body.acao || '');
      if (!key || !['bloquear', 'desbloquear'].includes(acao)) return res.status(400).json({ erro: 'Dados inválidos' });
      const quem = 'admin:' + (req.user.email || req.user.id);
      const r = await store.update('referrals', key, (cur) => {
        if (!cur || cur.status === 'pago') return undefined; // depois de pago não muda
        if (acao === 'bloquear') { if (cur.status === 'bloqueado') return undefined; cur.antes = cur.status; cur.status = 'bloqueado'; }
        else { if (cur.status !== 'bloqueado') return undefined; cur.status = cur.antes || 'cadastrado'; }
        cur.log = (cur.log || []).concat({ t: now(), s: cur.status, por: quem }); return cur;
      });
      if (!r.committed) return res.status(400).json({ erro: 'Essa indicação não pode ser alterada (já paga ou já está assim).' });
      if (acao === 'desbloquear' && r.value && r.value.referred) check(r.value.referred);
      res.json({ ok: true, status: r.value && r.value.status });
    } catch (e) { console.error('[admin/indicações:resolve]', e); res.status(500).json({ erro: 'Não deu pra salvar' }); }
  });

  return { onRegister, check, onActivity, welcome, trace, countNet, REWARD };
}

module.exports = { register };
