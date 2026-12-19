// Cryptotex — operações com saldo e liquidação autoritativos no servidor.
// A carteira e as operações ficam no MESMO documento transacional usado pelo ZPIX.
const crypto = require('crypto');
const API = 'https://api.binance.com';
const VIP_BONUS = 10; // cliente VIP (depósito de R$ 5.000 ou mais): +10 pontos no retorno
const PAYOUTS = [85, 28, 25, 95, 38, 35];
const MIN_AMOUNT = 1;
const MAX_AMOUNT = 5000;
const DURATIONS = new Set([60, 300, 900]);
const DEMO_START = 10000; // conta demo: R$ 10.000 de treino, guardados no servidor (iguais no celular e no computador)
const MIN_LEFT = 30000;   // faltando menos de 30 s para o minuto fechar, a entrada vai para o fechamento do minuto seguinte
// Expiração alinhada ao relógio (igual às corretoras): fecha no fim do minuto atual
// (ou do seguinte, se faltar menos de 30 s) e, para 5/15 min, soma os minutos restantes.
// Ex.: 12:35:25 + 1 min → 12:36:00 · 12:35:45 + 1 min → 12:37:00 · 12:35:25 + 5 min → 12:40:00
function expiryFor(createdAt, duration) {
  let close = Math.ceil(createdAt / 60000) * 60000;
  if (close - createdAt < MIN_LEFT) close += 60000;
  return close + (Math.round(duration / 60) - 1) * 60000;
}
const money = (n) => Math.round(Number(n) * 100) / 100;
const key = (s) => String(s || '').replace(/[.#$\[\]\/]/g, '_').slice(0, 200);
const now = () => Date.now();
const id = () => crypto.randomBytes(16).toString('hex');
let exchangeInfoCache = { at: 0, symbols: new Set() };
let processing = false;
const HOSTS = [API, 'https://data-api.binance.vision'];
let goodHost = null; // lembra qual endereço da Binance respondeu, para não perder tempo com o que bloqueia

async function binance(path) {
  let lastError;
  const order = goodHost ? [goodHost, ...HOSTS.filter(h => h !== goodHost)] : HOSTS;
  for (const host of order) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 7000);
    try {
      const r = await fetch(host + path, { headers: { Accept: 'application/json' }, signal: ctrl.signal, cache: 'no-store' });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const data = await r.json();
      goodHost = host;
      return data;
    } catch (e) { lastError = e; }
    finally { clearTimeout(timer); }
  }
  throw new Error('Binance indisponível: ' + (lastError && lastError.message || 'sem resposta'));
}
// A lista de pares é grande: carrega uma vez e depois atualiza em segundo plano,
// sem fazer nenhuma entrada esperar por ela.
let exchangeInfoLoading = null;
function refreshExchangeInfo() {
  if (!exchangeInfoLoading) {
    exchangeInfoLoading = binance('/api/v3/exchangeInfo').then(data => {
      exchangeInfoCache = { at: now(), symbols: new Set((data.symbols || [])
        .filter(s => s.status === 'TRADING' && s.isSpotTradingAllowed !== false && s.quoteAsset === 'USDT')
        .map(s => s.symbol)) };
    }).finally(() => { exchangeInfoLoading = null; });
  }
  return exchangeInfoLoading;
}
async function allowedSymbol(asset) {
  if (!exchangeInfoCache.at) await refreshExchangeInfo();
  else if (now() - exchangeInfoCache.at > 10 * 60 * 1000) refreshExchangeInfo().catch(e => console.warn('[trades:exchangeInfo]', e.message));
  const symbol = String(asset || '').toUpperCase() + 'USDT';
  if (!/^[A-Z0-9]{2,20}USDT$/.test(symbol) || !exchangeInfoCache.symbols.has(symbol)) throw new Error('Este ativo não possui par USDT ativo na Binance.');
  return symbol;
}
async function ticker(symbol) {
  const d = await binance('/api/v3/ticker/price?symbol=' + encodeURIComponent(symbol));
  const p = Number(d.price);
  if (!Number.isFinite(p) || p <= 0) throw new Error('Cotação inválida recebida da Binance.');
  return p;
}
// Mesma regra de volatilidade do app (candles de 1 minuto da Binance):
// movimento forte em 5 ou 15 min → retorno 28% ou 25%; normal → 85%.
// Uma única chamada à Binance por operação (não pesa o servidor).
async function minuteCloses(symbol) {
  const rows = await binance('/api/v3/klines?symbol=' + encodeURIComponent(symbol) + '&interval=1m&limit=200');
  return Array.isArray(rows) ? rows.map(x => Number(x[4])).filter(v => Number.isFinite(v) && v > 0) : [];
}
function volatilityPayout(c, price) {
  const L = c.length;
  if (L < 17) return 85;
  const r = [];
  for (let i = Math.max(1, L - 90); i < L; i++) { const x = Math.log(c[i] / c[i - 1]); if (Number.isFinite(x)) r.push(x); }
  if (r.length < 10) return 85;
  const mu = r.reduce((s, x) => s + x, 0) / r.length;
  const sd = Math.sqrt(r.reduce((s, x) => s + (x - mu) ** 2, 0) / r.length);
  const v = Math.max(sd / Math.sqrt(60), 0.00002);
  const z5 = Math.abs(Math.log(price / c[L - 6])) / (v * Math.sqrt(300));
  const z15 = Math.abs(Math.log(price / c[L - 16])) / (v * Math.sqrt(900));
  const z = Math.max(z5, z15);
  return z >= 3.6 ? 25 : z >= 2.6 ? 28 : 85;
}
async function expiryClose(symbol, expiresAt) {
  // A expiração é alinhada ao segundo; usamos o fechamento do candle Binance de 1 segundo.
  const start = Math.floor(expiresAt / 1000) * 1000;
  if (now() < start + 1250) return null;
  const rows = await binance('/api/v3/klines?symbol=' + encodeURIComponent(symbol) + '&interval=1s&startTime=' + start + '&endTime=' + (start + 999) + '&limit=1');
  if (!Array.isArray(rows) || !rows.length || Number(rows[0][0]) !== start) return null;
  const close = Number(rows[0][4]);
  return Number.isFinite(close) && close > 0 ? close : null;
}

function register(app, { store, auth, referral }) {
  const FILE_OK = process.env.ALLOW_FILE_TRADES === '1'; // só para testes locais sem Firebase
  const txOk = () => store.kind === 'firebase' || FILE_OK;
  // Índice de quem tem operação aberta: o robô de liquidação lê só esse índice (pequeno),
  // em vez de baixar todas as carteiras a cada segundo. Aguenta muito mais usuários sem atraso.
  const IDX = { wallets: 'openReal', demos: 'openDemo' };
  const markOpen = (col, userId) => store.set(IDX[col], userId, true).catch(e => console.warn('[trades:idx]', e.message));
  const walletCopy = (w) => w && typeof w === 'object' ? JSON.parse(JSON.stringify(w)) : { saldo: 0, transactions: [] };
  const withWallet = (userId, fn) => withAcct('wallets', userId, fn);
  const withAcct = async (col, userId, fn) => {
    let result;
    const r = await store.update(col, userId, (cur) => {
      const w = walletCopy(cur);
      if (col === 'demos' && (cur === null || cur === undefined || !Number.isFinite(Number(cur.saldo)))) w.saldo = DEMO_START;
      w.saldo = money(w.saldo || 0);
      w.transactions = Array.isArray(w.transactions) ? w.transactions : [];
      w.operations = Array.isArray(w.operations) ? w.operations : [];
      const out = fn(w) || {};
      result = out.result;
      if (out.abort) return undefined;
      w.saldo = money(w.saldo);
      if (w.operations.length > 250) w.operations = w.operations.slice(-250);
      return w;
    });
    return { committed: r.committed, wallet: r.value, result };
  };

  const view = (w) => {
    const operations = Array.isArray(w && w.operations) ? w.operations : [];
    return { open: operations.filter(x => x.status === 'open'), recent: operations.filter(x => x.status === 'settled').slice(-80).reverse() };
  };
  app.get('/api/trades', auth, async (req, res) => {
    try {
      if (!txOk()) return res.status(503).json({ erro: 'Operações indisponíveis: armazenamento transacional Firebase obrigatório.' });
      const [wr, dr] = await Promise.all([store.get('wallets', req.user.id), store.get('demos', req.user.id)]);
      const w = walletCopy(wr), d = dr ? walletCopy(dr) : null;
      const rv = view(w), dv = view(d);
      res.set('Cache-Control', 'no-store').json({
        saldo: money(w.saldo || 0), open: rv.open, recent: rv.recent,
        demo: { saldo: d && Number.isFinite(Number(d.saldo)) ? money(d.saldo) : DEMO_START, open: dv.open, recent: dv.recent },
        tabs: Array.isArray(req.user.tabs) ? req.user.tabs : null,
        prefs: readPrefs(req.user)
      });
    } catch (e) { console.error('[trades:list]', e); res.status(500).json({ erro: 'Não foi possível consultar as operações.' }); }
  });

  // Recarrega a conta demo (só se não houver operação demo aberta)
  app.post('/api/trades/demo/reload', auth, async (req, res) => {
    try {
      if (!txOk()) return res.status(503).json({ erro: 'Indisponível agora.' });
      const r = await withAcct('demos', req.user.id, (w) => {
        if (w.operations.some(x => x.status === 'open')) return { abort: true, result: 'busy' };
        w.saldo = DEMO_START; return { result: 'ok' };
      });
      if (r.result !== 'ok') return res.status(400).json({ erro: 'Espere as operações demo abertas terminarem.' });
      res.set('Cache-Control', 'no-store').json({ saldo: money(r.wallet.saldo) });
    } catch (e) { console.error('[trades:demo]', e); res.status(500).json({ erro: 'Não foi possível recarregar agora.' }); }
  });
  // Preferências de tela do cliente (valor da operação, conta real/demo, tempo, abas e a
  // configuração de cada gráfico). Só aparência/atalhos: nunca saldo nem operações.
  app.post('/api/prefs', auth, async (req, res) => {
    try {
      const clean = cleanPrefs(req.body && req.body.prefs);
      if (!clean) return res.status(400).json({ erro: 'Preferências inválidas.' });
      await store.update('users', req.user.id, (u) => { if (!u) return undefined; u.prefs = clean; return u; });
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ erro: 'Não foi possível salvar.' }); }
  });
  // Abas de moedas do gráfico (as mesmas no celular e no computador)
  app.post('/api/tabs', auth, async (req, res) => {
    try {
      const tabs = (Array.isArray(req.body.tabs) ? req.body.tabs : []).map(x => String(x || '').toUpperCase()).filter(x => /^[A-Z0-9]{2,12}$/.test(x));
      const uniq = [...new Set(tabs)].slice(0, 12);
      if (!uniq.length) uniq.push('BTC');
      await store.update('users', req.user.id, (u) => { if (!u) return undefined; u.tabs = uniq; return u; });
      res.json({ tabs: uniq });
    } catch (e) { res.status(500).json({ erro: 'Não foi possível salvar.' }); }
  });

  app.post('/api/trades/open', auth, async (req, res) => {
    try {
      const demo = req.body.demo === true;
      const col = demo ? 'demos' : 'wallets';
      if (!txOk()) return res.status(503).json({ erro: 'Operações indisponíveis: armazenamento transacional Firebase obrigatório.' });
      const asset = String(req.body.asset || '').toUpperCase();
      const direction = Number(req.body.direction);
      const amount = money(req.body.amount);
      const duration = Number(req.body.duration);
      if (![1, -1].includes(direction)) return res.status(400).json({ erro: 'Direção inválida.' });
      if (!Number.isFinite(amount) || amount < MIN_AMOUNT || amount > MAX_AMOUNT) return res.status(400).json({ erro: 'Valor da operação inválido.' });
      if (!DURATIONS.has(duration)) return res.status(400).json({ erro: 'Tempo de operação inválido.' });

      const symbol = await allowedSymbol(asset);
      // Preço e velas buscados ao mesmo tempo (antes era um depois do outro).
      const [entryPrice, closes] = await Promise.all([ticker(symbol), minuteCloses(symbol)]);
      const payout = volatilityPayout(closes, entryPrice) + (req.user && req.user.vip ? VIP_BONUS : 0);
      const quotedPayout = Number(req.body.quotedPayout);
      // Se o retorno mudou entre a tela e o servidor, não abre: avisa o novo valor para o jogador conferir.
      if (PAYOUTS.includes(quotedPayout) && quotedPayout !== payout) {
        return res.set('Cache-Control', 'no-store').json({ changed: true, asset, payout });
      }
      const createdAt = now();
      const expiresAt = expiryFor(createdAt, duration);
      const operation = {
        id: id(), asset, symbol, direction, amount, entryPrice,
        createdAt, expiresAt, payout, status: 'open'
      };
      if (demo) operation.demo = true;
      const r = await withAcct(col, req.user.id, (w) => {
        if (w.saldo < amount) return { abort: true, result: 'insufficient' };
        w.saldo = money(w.saldo - amount);
        w.operations.push(operation);
        return { result: 'opened' };
      });
      if (r.result !== 'opened') return res.status(400).json({ erro: demo ? 'Saldo demo insuficiente.' : 'Saldo insuficiente.' });
      markOpen(col, req.user.id);
      res.set('Cache-Control', 'no-store').json({ operation, saldo: money(r.wallet.saldo) });
    } catch (e) {
      const msg = String(e.message || '');
      const client = /ativo não possui|inválida|Valor da|Direção|Tempo de/.test(msg);
      console.error('[trades:open]', msg);
      res.status(client ? 400 : 503).json({ erro: client ? msg : 'Não foi possível confirmar o preço na Binance. Tente novamente.' });
    }
  });

  // Liquida uma operação vencida (carteira real ou demo)
  async function settleOne(col, userId, op) {
    let exitPrice;
    try { exitPrice = await expiryClose(op.symbol, op.expiresAt); }
    catch (e) { console.error('[trades:price]', op.id, e.message); return; }
    if (!exitPrice) return; // sem candle confiável, não liquida nem inventa preço
    const r = await withAcct(col, userId, (w) => {
      const current = w.operations.find(x => x.id === op.id);
      if (!current || current.status !== 'open') return { abort: true, result: 'already_settled' };
      const result = exitPrice === current.entryPrice ? 'e' :
        ((exitPrice > current.entryPrice) === (current.direction > 0) ? 'w' : 'l');
      const profit = result === 'w' ? money(current.amount * current.payout / 100) :
        result === 'l' ? -money(current.amount) : 0;
      if (result === 'w') w.saldo = money(w.saldo + current.amount + profit);
      else if (result === 'e') w.saldo = money(w.saldo + current.amount);
      current.exitPrice = exitPrice;
      current.result = result;
      current.profit = profit;
      current.settledAt = now();
      current.status = 'settled';
      current.priceSource = 'binance_spot_1s_kline';
      if (col === 'wallets') {
        // Movimentação (para o Indique e Ganhe): toda operação encerrada conta, ganhando ou perdendo.
        w.mov = money((w.mov || 0) + current.amount);
        // Carteira promocional (bônus): libera para saque depois de movimentar o valor exigido (12x boas-vindas e 12x indicação).
        if (w.promoNeed > 0) {
          w.promoNeed = money(Math.max(0, w.promoNeed - current.amount));
          if (w.promoNeed === 0) { w.promo = 0; delete w.promoBase; } // movimentação completa: bônus e lucro viram saldo livre
        }
        if (w.promo > 0 && w.saldo < w.promo) w.promo = money(Math.max(0, w.saldo)); // bônus perdido em operações não trava o resto
      }
      return { result: 'settled' };
    });
    if (col === 'wallets' && r && r.result === 'settled' && referral) referral.onActivity(userId);
  }
  let indexed = false;
  async function processDue() {
    if (processing || !txOk()) return;
    processing = true;
    try {
      for (const col of ['wallets', 'demos']) {
        // 1ª volta depois de ligar: olha todas as carteiras uma vez para montar o índice.
        const ids = indexed ? Object.keys(await store.all(IDX[col]) || {}) : Object.keys(await store.all(col) || {});
        for (const userId of ids) {
          const acc = await store.get(col, userId);
          const operations = Array.isArray(acc && acc.operations) ? acc.operations : [];
          const opens = operations.filter(op => op && op.status === 'open');
          if (!opens.length) {
            if (indexed) {
              await store.del(IDX[col], userId);
              // confere de novo: se uma operação abriu bem nesse instante, volta para o índice
              const again = await store.get(col, userId);
              if (again && Array.isArray(again.operations) && again.operations.some(x => x && x.status === 'open')) markOpen(col, userId);
            }
            continue;
          }
          if (!indexed) markOpen(col, userId);
          for (const op of opens) if (op.expiresAt <= now()) await settleOne(col, userId, op);
        }
      }
      indexed = true;
    } catch (e) { console.error('[trades:worker]', e); }
    finally { processing = false; }
  }
  refreshExchangeInfo().catch(e => console.warn('[trades:exchangeInfo]', e.message));
  const timer = setInterval(processDue, 1000);
  if (timer.unref) timer.unref();
  processDue();
}

const PREF_KEYS = ['acct', 'amt', 'tf', 'tabs', 'curK', 'lay', 'mc', 'cfg', 'civ', 'cm', 'ind', 'indP', 'ma', 'pt'];
// Guarda como texto (JSON) para o Firebase não reclamar de chaves; limite de tamanho para não pesar.
function cleanPrefs(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return null;
  const o = {};
  for (const k of PREF_KEYS) if (p[k] !== undefined && p[k] !== null) o[k] = p[k];
  if (o.acct !== undefined && o.acct !== 'demo' && o.acct !== 'real') delete o.acct;
  const txt = JSON.stringify(o);
  return txt.length > 20000 ? null : txt;
}
function readPrefs(u) {
  try { const p = u && u.prefs ? JSON.parse(u.prefs) : null; return p && typeof p === 'object' ? p : null; } catch (e) { return null; }
}
module.exports = { register, expiryFor, readPrefs };
